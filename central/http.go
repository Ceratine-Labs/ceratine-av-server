package central

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"html/template"

	"github.com/jackc/pgx/v5"
)

//go:embed web
var web embed.FS

// Server is the Admin site and the API for VPN Centers.
type Server struct {
	Publisher *Publisher
	Store     *Store
	Auth      *Auth
	Keeper    *Keeper
	templates *template.Template
	slots     chan struct{}
	work      chan struct{}
}

func NewServer(store *Store, auth *Auth, keeper *Keeper) (*Server, error) {
	t, err := template.New("pages").Funcs(funcs).ParseFS(web, "web/*.html")
	if err != nil {
		return nil, err
	}
	server := &Server{Store: store, Auth: auth, Keeper: keeper, templates: t, slots: make(chan struct{}, 32), work: make(chan struct{}, 1)}
	if keeper != nil {
		server.Publisher = keeper.Publisher
	}
	auth.loginFailure = func(w http.ResponseWriter) {
		server.login(w, http.StatusUnauthorized, "Sign-in could not be completed. Please try again.")
	}
	return server, nil
}

var assetTypes = map[string]string{".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".png": "image/png", ".svg": "image/svg+xml", ".woff2": "font/woff2"}

func asset(w http.ResponseWriter, name string) {
	b, err := web.ReadFile("web/" + name)
	kind := assetTypes[path.Ext(name)]
	if err != nil || kind == "" {
		http.Error(w, "Not found", 404)
		return
	}
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.Write(b)
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// For VPN Centers, each with its own key.
	mux.HandleFunc("GET /api/v1/threat-list", s.threatList)
	mux.HandleFunc("POST /api/v1/lookup", s.lookup)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if s.Store.DB.Ping(r.Context()) != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		w.Write([]byte("ok\n"))
	})
	// What anybody may see: a way in, and nothing about what is behind it.
	for _, name := range []string{"login.css", "font.woff2", "favicon.svg"} {
		mux.HandleFunc("GET /assets/"+name, func(w http.ResponseWriter, r *http.Request) { asset(w, name) })
	}
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) { s.login(w, 200, "") })
	mux.HandleFunc("GET /auth/start", s.Auth.Start)
	mux.HandleFunc("GET /auth/callback", s.Auth.Callback)
	mux.HandleFunc("POST /auth/backchannel-logout", s.Auth.Backchannel)
	// For admins.
	for _, name := range []string{"app.css", "app.js"} {
		mux.HandleFunc("GET /assets/"+name, s.protected(func(w http.ResponseWriter, r *http.Request, p Principal) { asset(w, name) }))
	}
	mux.HandleFunc("GET /assets/icons/{name}", s.protected(func(w http.ResponseWriter, r *http.Request, p Principal) {
		asset(w, "icons/"+path.Base(r.PathValue("name")))
	}))
	mux.HandleFunc("GET /{$}", s.protected(s.home))
	mux.HandleFunc("GET /threats", s.protected(s.threats))
	mux.HandleFunc("GET /threats/{id}", s.protected(s.threat))
	mux.HandleFunc("GET /sources", s.protected(s.sourcesPage))
	mux.HandleFunc("GET /sources/{id}", s.protected(s.source))
	mux.HandleFunc("GET /check", s.protected(s.check))
	mux.HandleFunc("POST /check", s.protected(s.check))
	mux.HandleFunc("GET /servers", s.protected(adminOnly(s.servers)))
	mux.HandleFunc("GET /customers", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/servers", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /admins", s.protected(adminOnly(s.admins)))
	mux.HandleFunc("GET /activity", s.protected(s.activity))
	mux.HandleFunc("GET /api/sources", s.protected(s.sourcesState))
	mux.HandleFunc("POST /actions/{action}", s.protected(s.action))
	base, _ := url.Parse(s.Auth.cfg.BaseURL)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		// Not "no-referrer": with that a browser sends "Origin: null" with our own
		// forms, and the check on it refuses every button.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self' "+s.Auth.cfg.Issuer+"; frame-ancestors 'none'; base-uri 'none'")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if strings.HasPrefix(s.Auth.cfg.BaseURL, "https://") {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if r.Host != base.Host {
			http.Error(w, "Unknown host", 421)
			return
		}
		select {
		case s.slots <- struct{}{}:
			defer func() { <-s.slots }()
		default:
			http.Error(w, "Service busy", 503)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
		defer cancel()
		mux.ServeHTTP(w, r.WithContext(ctx))
	})
}
func (s *Server) protected(next func(http.ResponseWriter, *http.Request, Principal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.Auth.principal(r)
		if err != nil {
			if !errors.Is(err, ErrDenied) {
				http.Error(w, "Admin access unavailable", 503)
			} else if strings.HasPrefix(r.URL.Path, "/api/") || r.Method != "GET" {
				http.Error(w, "Admin sign-in required", 401)
			} else {
				http.Redirect(w, r, "/login", 303)
			}
			return
		}
		next(w, r, p)
	}
}
func adminOnly(next func(http.ResponseWriter, *http.Request, Principal)) func(http.ResponseWriter, *http.Request, Principal) {
	return func(w http.ResponseWriter, r *http.Request, p Principal) {
		if p.Role != "admin" {
			http.Redirect(w, r, "/", 303)
			return
		}
		next(w, r, p)
	}
}

// login is the standalone sign-in page. It names no part of the site.
func (s *Server) login(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = s.templates.ExecuteTemplate(w, "login", message)
}

// Page is what every page's template gets.
type Page struct {
	Title, View, Nav string
	P                Principal
	// Done is what just worked; Trouble what did not, when there is no form to go
	// back to.
	Done, Trouble string
	// Draft is a form on its way back to the person, for app.js to fill in again.
	Draft any
	// Waiting is how many readings wait for a person: the mark in the menu.
	Waiting int
	Data    any
}

// Kinds and Levels are the choices in the filter.
func (Page) Kinds() []string  { return []string{"malware", "driver", "certificate", "remote_tool"} }
func (Page) Levels() []string { return []string{"critical", "high", "medium", "low"} }

func (s *Server) page(w http.ResponseWriter, r *http.Request, p Principal, status int, page Page) {
	if p.Subject == "" {
		// Never a part of the site without a person.
		s.login(w, status, "")
		return
	}
	page.P = p
	page.Done = doneWords[r.URL.Query().Get("done")]
	if id := r.URL.Query().Get("draft"); id != "" {
		if d, err := s.Store.Draft(r.Context(), p.Subject, id); err == nil && d.Path == r.URL.Path {
			form := url.Values(d.Form)
			page.Draft = map[string]any{"dialog": form.Get("dialog"), "error": d.Error, "form": form}
			if form.Get("dialog") == "" {
				page.Trouble = d.Error
			}
		}
	}
	if err := s.Store.DB.QueryRow(r.Context(), `SELECT count(*) FROM refreshes r JOIN sources s ON s.id=r.source WHERE r.state='waiting' AND s.enabled`).Scan(&page.Waiting); err != nil {
		http.Error(w, "The database does not answer", 503)
		return
	}
	var out strings.Builder
	if err := s.templates.ExecuteTemplate(&out, "layout", page); err != nil {
		log.Printf("Page %s: %v", page.View, err)
		http.Error(w, "This page could not be drawn", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(out.String()))
}

// broken answers for a page whose figures could not be read.
func (s *Server) broken(w http.ResponseWriter, r *http.Request, p Principal, err error) {
	status, message := 503, "The database does not answer. Try again in a minute."
	if errors.Is(err, pgx.ErrNoRows) {
		status, message = 404, "There is nothing here."
	} else {
		log.Printf("%s: %v", r.URL.Path, err)
	}
	s.page(w, r, p, status, Page{Title: "Not found", View: "broken", Data: message})
}

// doneWords are the only words an address can put on a page.
var doneWords = map[string]string{
	"accepted": "Live, and on the threat list.", "refused": "Left out. What was live stays.", "undone": "Back to the one before.",
	"off": "Switched off. Nothing of it is served.", "on": "Switched on.", "refresh": "Refreshing. This page follows it.",
	"paused": "Paused. The list that is out stays.", "resumed": "Publishing again.",
	"allowed": "Allowed for everybody.", "disallowed": "No longer allowed.", "withdrawn": "Withdrawn. It is off the threat list.", "back": "Back on the threat list.",
	"added": "Added, and on the threat list.", "server-withdrawn": "The key no longer works.", "admin": "Saved.", "synced": "The Auth Center has the list of admins.",
}

// deed is one thing a button does.
type deed struct {
	// stepUp asks for the second factor when the last one is over ten minutes old.
	// Everything that changes what servers are given, or who may come in, does.
	stepUp, admin bool
	done          string
	do            func(*Server, context.Context, Principal, url.Values) (to string, err error)
	// publish is the line the new release gets, when the threat list may change.
	publish string
}

var deeds = map[string]deed{
	"source-accept": {stepUp: true, done: "accepted", publish: "%s accepted", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		return "", s.Store.Accept(ctx, p, f.Get("source"), number(f.Get("refresh")))
	}},
	"source-accept-all": {stepUp: true, done: "accepted", publish: "Waiting sources accepted", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		return "", s.Store.AcceptAll(ctx, p)
	}},
	"source-refuse": {done: "refused", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		return "", s.Store.Refuse(ctx, p, f.Get("source"), number(f.Get("refresh")))
	}},
	"source-undo": {stepUp: true, done: "undone", publish: "%s undone", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		return "", s.Store.Undo(ctx, p, f.Get("source"))
	}},
	"source-off": {stepUp: true, done: "off", publish: "%s switched off", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		return "", s.Store.SwitchSource(ctx, p, f.Get("source"), false)
	}},
	"source-on": {stepUp: true, done: "on", publish: "%s switched on", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		return "", s.Store.SwitchSource(ctx, p, f.Get("source"), true)
	}},
	"source-refresh": {done: "refresh", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		err := s.Store.RefreshSoon(ctx, p, f.Get("source"))
		if err == nil && s.Keeper != nil {
			s.Keeper.Ring()
		}
		return "", err
	}},
	"list-pause": {stepUp: true, done: "paused", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		return "", s.Store.Pause(ctx, p, true)
	}},
	"list-resume": {stepUp: true, done: "resumed", publish: "Publishing resumed", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		return "", s.Store.Pause(ctx, p, false)
	}},
	"allow": {stepUp: true, done: "allowed", publish: "A file allowed for everybody", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		return "", s.Store.Allow(ctx, p, strings.Fields(strings.ReplaceAll(f.Get("sha256"), ",", " ")), f.Get("name"), f.Get("why"))
	}},
	"disallow": {stepUp: true, done: "disallowed", publish: "A file no longer allowed", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		return "", s.Store.EndAllow(ctx, p, f.Get("sha256"))
	}},
	"threat-withdraw": {stepUp: true, done: "withdrawn", publish: "A threat withdrawn", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		return "", s.Store.WithdrawThreat(ctx, p, f.Get("threat"), f.Get("why"))
	}},
	"threat-back": {stepUp: true, done: "back", publish: "A threat put back", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		return "", s.Store.PutBack(ctx, p, f.Get("threat"))
	}},
	"threat-add": {stepUp: true, done: "added", publish: "One of our own added", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		id, err := s.Store.AddThreat(ctx, p, OwnThreat{What: f.Get("what"), Name: f.Get("name"), Level: f.Get("level"), Why: f.Get("why"), Reference: f.Get("reference"), Values: f.Get("values"), Issuer: f.Get("issuer")})
		return "/threats/" + id, err
	}},
	"server-withdraw": {stepUp: true, admin: true, done: "server-withdrawn", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		return "", s.Store.WithdrawServer(ctx, p, f.Get("server"))
	}},
	"admin-add": {stepUp: true, admin: true, done: "admin", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		return "", s.Auth.AddAdmin(ctx, p.Subject, f.Get("email"), f.Get("name"), f.Get("role"))
	}},
	"admin-change": {stepUp: true, admin: true, done: "admin", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		return "", s.Auth.ChangeAdmin(ctx, p.Subject, f.Get("admin"), f.Get("role"), f.Get("enabled") == "yes")
	}},
	"admin-sync": {admin: true, done: "synced", do: func(s *Server, ctx context.Context, p Principal, f url.Values) (string, error) {
		return "", s.Auth.SyncAccess(ctx, p.Subject)
	}},
}

func number(s string) int64 {
	var n int64
	if _, err := fmt.Sscan(s, &n); err != nil {
		return 0
	}
	return n
}

var sitePath = regexp.MustCompile(`^/(threats(/[a-z0-9:._-]{1,140})?|sources(/[a-z0-9]{1,40})?|check|servers|admins)?$`)

// action carries out one button. A form that needs a second factor, or that is
// not right, goes back to the person on the page it came from, filled in.
func (s *Server) action(w http.ResponseWriter, r *http.Request, p Principal) {
	if r.Header.Get("Origin") != s.Auth.cfg.BaseURL {
		http.Error(w, "Origin refused", 403)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if r.ParseForm() != nil {
		http.Error(w, "The form is too large", 400)
		return
	}
	if !same(p.CSRF, r.PostForm.Get("csrf")) {
		http.Error(w, "The page is too old. Go back, reload it and try again.", 403)
		return
	}
	name := r.PathValue("action")
	if name == "logout" {
		s.Auth.Logout(w, r, p)
		return
	}
	from := r.PostForm.Get("from")
	if !sitePath.MatchString(from) {
		from = "/"
	}
	form := url.Values{}
	for k, v := range r.PostForm {
		if k != "csrf" {
			form[k] = v
		}
	}
	back := func(message, to string) {
		id, err := s.Store.KeepDraft(r.Context(), p.Subject, Draft{Path: from, Error: message, Form: form})
		if err != nil {
			s.broken(w, r, p, err)
			return
		}
		http.Redirect(w, r, to+id, 303)
	}
	d, known := deeds[name]
	makesKey := name == "server-add" || name == "server-key"
	if !known && !makesKey {
		http.NotFound(w, r)
		return
	}
	if makesKey {
		d = deed{stepUp: true, admin: true}
	}
	if d.admin && p.Role != "admin" {
		http.Error(w, "Only a full admin can do this", 403)
		return
	}
	if d.stepUp && !p.SteppedUp() {
		back("", "/auth/start?fresh=1&draft=")
		return
	}
	// One change at a time: composing the threat list reads the whole database.
	select {
	case s.work <- struct{}{}:
		defer func() { <-s.work }()
	case <-time.After(20 * time.Second):
		back("Another change is still under way. Try again.", from+"?draft=")
		return
	}
	if makesKey {
		key := NewKey{Server: form.Get("name"), Again: name == "server-key"}
		var err error
		if key.Again {
			key.Server, key.Key, err = s.Store.RenewKey(r.Context(), p, form.Get("server"))
		} else {
			key.Key, err = s.Store.AddServer(r.Context(), p, key.Server)
		}
		if err != nil {
			back(words(err), from+"?draft=")
			return
		}
		// The one time the key is shown: this answer, and no address that could be
		// opened again.
		s.serversPage(w, r, p, key)
		return
	}
	to, err := d.do(s, r.Context(), p, form)
	if err != nil {
		back(words(err), from+"?draft=")
		return
	}
	if d.publish != "" {
		why := d.publish
		if strings.Contains(why, "%s") {
			why = fmt.Sprintf(why, SourceName(form.Get("source")))
		}
		if err = s.Store.Publish(r.Context(), s.Publisher, why); err != nil {
			log.Printf("Threat list: %v", err)
			back("Saved, but the new threat list could not be made: "+words(err), from+"?draft=")
			return
		}
	}
	if to == "" {
		to = from
	}
	http.Redirect(w, r, to+"?done="+d.done, 303)
}

// words is an error as the page says it: ours as they are, the database's never.
func words(err error) string {
	switch {
	case errors.Is(err, ErrDenied):
		return "Your sign-in no longer allows this. Sign in again."
	case errors.Is(err, ErrConflict):
		return "Somebody was first. Look at the page again."
	case errors.Is(err, pgx.ErrNoRows):
		return "It is no longer there."
	case strings.Contains(err.Error(), "SQLSTATE"), strings.Contains(err.Error(), "context "):
		log.Printf("Action: %v", err)
		return "It did not work. Nothing was changed; try again."
	}
	return capital(err.Error()) + "."
}
func (s *Server) sourcesState(w http.ResponseWriter, r *http.Request, p Principal) {
	list, err := s.Store.SourceStates(r.Context())
	if err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	out := map[string]string{}
	for _, v := range list {
		out[v.ID] = v.State()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
