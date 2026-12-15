package central

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed web/*
var web embed.FS

type Server struct {
	Publisher *Publisher
	Store     *Store
	Auth      *Auth
	Validator Validator
	templates *template.Template
	slots     chan struct{}
	work      chan struct{}
}
type Page struct {
	Publishing                       bool
	Title, View, Error, CSRF, Access string
	Principal                        Principal
	Artifacts                        []Artifact
	Artifact                         Artifact
	Releases                         []Release
	Staff                            []Staff
	Audits                           []Audit
}

func NewServer(store *Store, auth *Auth, validator Validator) (*Server, error) {
	funcs := template.FuncMap{"short": func(s string) string {
		if len(s) > 12 {
			return s[:12]
		}
		return s
	}, "time": func(t time.Time) string { return t.UTC().Format("02 Jan 2006 15:04 UTC") }, "pretty": func(b json.RawMessage) string { return pretty(b) }, "yes": func(b bool) string {
		if b {
			return "passed"
		}
		return "failed"
	}, "info": func(title, text string) map[string]string { return map[string]string{"Title": title, "Text": text} }}
	t, err := template.New("pages").Funcs(funcs).ParseFS(web, "web/*.html")
	if err != nil {
		return nil, err
	}
	server := &Server{Store: store, Auth: auth, Validator: validator, templates: t, slots: make(chan struct{}, 16), work: make(chan struct{}, 1)}
	auth.loginFailure = func(w http.ResponseWriter) {
		server.render(w, Page{Title: "Admin sign-in", View: "login", Error: "Sign-in could not be completed. Please try again."}, http.StatusUnauthorized)
	}
	return server, nil
}
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/antivirus-native-bundle", s.nativeFeed)
	mux.HandleFunc("GET /assets/app.css", s.protected(func(w http.ResponseWriter, r *http.Request, p Principal) {
		b, _ := web.ReadFile("web/app.css")
		w.Header().Set("Content-Type", "text/css")
		w.Write(b)
	}))
	mux.HandleFunc("GET /assets/app.js", s.protected(func(w http.ResponseWriter, r *http.Request, p Principal) {
		b, _ := web.ReadFile("web/app.js")
		w.Header().Set("Content-Type", "text/javascript")
		w.Write(b)
	}))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if s.Store.DB.Ping(r.Context()) != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /assets/login.css", func(w http.ResponseWriter, r *http.Request) {
		b, _ := web.ReadFile("web/login.css")
		w.Header().Set("Content-Type", "text/css")
		w.Write(b)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		p := Page{Title: "Admin sign-in", View: "login"}
		if r.URL.Query().Get("error") == "signin" {
			p.Error = "Sign-in could not be completed. Please try again."
		}
		s.render(w, p, 200)
	})
	mux.HandleFunc("GET /auth/start", s.Auth.Start)
	mux.HandleFunc("GET /auth/callback", s.Auth.Callback)
	mux.HandleFunc("POST /auth/backchannel-logout", s.Auth.Backchannel)
	mux.HandleFunc("GET /{$}", s.protected(s.catalogue))
	mux.HandleFunc("GET /artifacts/{hash}", s.protected(s.artifact))
	mux.HandleFunc("GET /releases", s.protected(s.releases))
	mux.HandleFunc("GET /staff", s.protected(s.staff))
	mux.HandleFunc("GET /audit", s.protected(s.auditPage))
	mux.HandleFunc("GET /api/artifacts", s.protected(func(w http.ResponseWriter, r *http.Request, p Principal) {
		v, e := s.Store.Artifacts(r.Context())
		s.json(w, v, e)
	}))
	mux.HandleFunc("GET /api/artifacts/{hash}", s.protected(func(w http.ResponseWriter, r *http.Request, p Principal) {
		v, e := s.Store.Artifact(r.Context(), r.PathValue("hash"))
		s.json(w, v, e)
	}))
	mux.HandleFunc("GET /api/releases", s.protected(func(w http.ResponseWriter, r *http.Request, p Principal) {
		v, e := s.Store.Releases(r.Context())
		s.json(w, v, e)
	}))
	mux.HandleFunc("POST /actions/{action}", s.protected(s.action))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; form-action 'self' "+s.Auth.cfg.Issuer+"; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if strings.HasPrefix(s.Auth.cfg.BaseURL, "https://") {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		base, _ := url.Parse(s.Auth.cfg.BaseURL)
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
		ctx, cancel := context.WithTimeout(r.Context(), 150*time.Second)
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
func (s *Server) render(w http.ResponseWriter, p Page, status int) {
	p.Publishing = s.Publisher != nil
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	view := "layout"
	// Never render the application shell without an authenticated principal.
	if p.Principal.Subject == "" {
		view = "login"
	}
	_ = s.templates.ExecuteTemplate(w, view, p)
}
func (s *Server) failure(w http.ResponseWriter, p Principal, err error) {
	status := 400
	message := err.Error()
	if errors.Is(err, pgx.ErrNoRows) {
		status = 404
		message = "Record not found"
	}
	s.render(w, Page{Title: "Action needs attention", View: "error", Error: message, Principal: p, CSRF: p.CSRF}, status)
}
func (s *Server) json(w http.ResponseWriter, v any, err error) {
	if err != nil {
		http.Error(w, "Catalogue unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func (s *Server) catalogue(w http.ResponseWriter, r *http.Request, p Principal) {
	v, e := s.Store.Artifacts(r.Context())
	if e != nil {
		http.Error(w, "Catalogue unavailable", 503)
		return
	}
	s.render(w, Page{Title: "Definition catalogue", View: "catalogue", Principal: p, CSRF: p.CSRF, Artifacts: v}, 200)
}
func (s *Server) artifact(w http.ResponseWriter, r *http.Request, p Principal) {
	v, e := s.Store.Artifact(r.Context(), r.PathValue("hash"))
	if e != nil {
		s.failure(w, p, e)
		return
	}
	s.render(w, Page{Title: v.Label, View: "artifact", Principal: p, CSRF: p.CSRF, Artifact: v}, 200)
}
func (s *Server) releases(w http.ResponseWriter, r *http.Request, p Principal) {
	v, e := s.Store.Releases(r.Context())
	if e != nil {
		http.Error(w, "Release history unavailable", 503)
		return
	}
	s.render(w, Page{Title: "Release approvals", View: "releases", Principal: p, CSRF: p.CSRF, Releases: v}, 200)
}
func (s *Server) staff(w http.ResponseWriter, r *http.Request, p Principal) {
	if p.Role != "admin" {
		http.Error(w, "Administrator access required", 403)
		return
	}
	v, e := s.Store.Staff(r.Context())
	if e != nil {
		http.Error(w, "Administrative account list unavailable", 503)
		return
	}
	s.render(w, Page{Title: "Admin access", View: "staff", Principal: p, CSRF: p.CSRF, Staff: v, Access: s.Store.AccessStatus(r.Context())}, 200)
}
func (s *Server) auditPage(w http.ResponseWriter, r *http.Request, p Principal) {
	v, e := s.Store.Audits(r.Context())
	if e != nil {
		http.Error(w, "Audit unavailable", 503)
		return
	}
	s.render(w, Page{Title: "Activity", View: "audit", Principal: p, CSRF: p.CSRF, Audits: v}, 200)
}
func (s *Server) action(w http.ResponseWriter, r *http.Request, p Principal) {
	if r.Header.Get("Origin") != s.Auth.cfg.BaseURL {
		http.Error(w, "Origin refused", 403)
		return
	}
	// One mutation at a time bounds uploads and expensive validation per server.
	select {
	case s.work <- struct{}{}:
		defer func() { <-s.work }()
	default:
		http.Error(w, "Another action is running; retry shortly", 409)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 6<<20)
	var err error
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		err = r.ParseMultipartForm(6 << 20)
		if r.MultipartForm != nil {
			defer r.MultipartForm.RemoveAll()
		}
	} else {
		err = r.ParseForm()
	}
	if err != nil {
		http.Error(w, "Invalid or oversized form", 400)
		return
	}
	if !same(p.CSRF, r.PostForm.Get("csrf")) {
		http.Error(w, "Form expired; reload and retry", 403)
		return
	}
	action := r.PathValue("action")
	dest := "/"
	hash := r.PostForm.Get("hash")
	switch action {
	case "logout":
		s.Auth.Logout(w, r, p)
		return
	case "stage":
		var rules, tests []byte
		rules, err = upload(r, "rules", 1<<20)
		if err == nil {
			tests, err = upload(r, "fixtures", 4<<20)
		}
		var fixtures []Fixture
		if err == nil {
			err = decodeFixtures(tests, &fixtures)
		}
		if err == nil {
			hash, err = s.Store.Stage(r.Context(), s.Validator, p.Subject, r.PostForm.Get("label"), rules, fixtures)
		}
		dest = "/artifacts/" + hash
	case "tests":
		var tests []byte
		tests, err = upload(r, "fixtures", 4<<20)
		var fixtures []Fixture
		if err == nil {
			err = decodeFixtures(tests, &fixtures)
		}
		if err == nil {
			err = s.Store.ReplaceTests(r.Context(), p.Subject, hash, fixtures)
		}
		dest = "/artifacts/" + hash
	case "validate":
		err = s.Store.Validate(r.Context(), s.Validator, p.Subject, hash)
		dest = "/artifacts/" + hash
	case "review":
		if r.PostForm.Get("state") == "approved" && r.PostForm.Get("confirmed") != "yes" {
			err = errors.New("confirm the rule and commercial permission review")
		} else {
			err = s.Store.Review(r.Context(), p.Subject, r.PostForm.Get("fingerprint"), r.PostForm.Get("state"), r.PostForm.Get("note"))
		}
		dest = "/artifacts/" + hash
	case "promote":
		if s.Publisher != nil {
			_, err = s.Store.Publish(r.Context(), p, hash, s.Validator.BuildID(), r.PostForm.Get("note"), s.Publisher)
		} else {
			_, err = s.Store.Promote(r.Context(), p, hash, s.Validator.BuildID(), r.PostForm.Get("note"))
		}
		dest = "/releases"
	case "revoke":
		var seq int64
		seq, err = strconv.ParseInt(r.PostForm.Get("sequence"), 10, 64)
		if err == nil {
			err = s.Store.Revoke(r.Context(), p, seq, r.PostForm.Get("note"))
		}
		dest = "/releases"
	case "staff":
		if !p.Fresh() {
			http.Error(w, "Fresh administrator authentication required", 403)
			return
		}
		err = s.Store.SetStaff(r.Context(), p.Subject, Staff{Subject: r.PostForm.Get("subject"), Email: r.PostForm.Get("email"), Name: r.PostForm.Get("name"), Role: r.PostForm.Get("role"), Enabled: r.PostForm.Get("enabled") == "yes"})
		dest = "/staff"
	case "sync":
		if !p.Fresh() {
			http.Error(w, "Fresh administrator authentication required", 403)
			return
		}
		err = s.Auth.SyncAccess(r.Context(), p.Subject)
		dest = "/staff"
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.failure(w, p, err)
		return
	}
	http.Redirect(w, r, dest, 303)
}
func upload(r *http.Request, name string, limit int64) ([]byte, error) {
	f, _, e := r.FormFile(name)
	if e != nil {
		return nil, errors.New("select both required JSON files")
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("uploaded file exceeds its limit")
	}
	return b, e
}
func decodeFixtures(raw []byte, target *[]Fixture) error {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if e := d.Decode(target); e != nil {
		return errors.New("invalid test suite JSON")
	}
	var tail any
	if d.Decode(&tail) != io.EOF {
		return errors.New("extra test suite content")
	}
	return validateFixtures(*target)
}
