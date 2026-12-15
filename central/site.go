package central

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Ceratine-Labs/ceratine-av-server/sources"
)

// The pages of the Admin site. Each reads what it shows and hands it to its
// template; every figure on them is counted, none is written down.

var kindNames = map[string][2]string{
	sources.Malware: {"Malware", "threats.svg"}, sources.Driver: {"Driver", "hardware.png"},
	sources.Certificate: {"Certificate", "certificates.png"}, sources.RemoteTool: {"Remote tool", "tools.png"}, sources.GoodFiles: {"Known good", "ok.png"},
}
var levelTones = map[string]string{"critical": "bad", "high": "bad", "medium": "warn", "low": "plain"}
var stateWords = map[string][2]string{
	"fresh": {"Fresh", "ok"}, "waiting": {"Waits for you", "warn"}, "refreshing": {"Refreshing", "accent"}, "failed": {"Failed", "bad"}, "off": {"Off", "plain"}, "new": {"Not read yet", "plain"}, "old": {"Overdue", "warn"},
	"live": {"Live", "ok"}, "replaced": {"Earlier", "plain"}, "undone": {"Undone", "warn"}, "refused": {"Left out", "plain"}, "unchanged": {"No change", "ok"}, "running": {"Refreshing", "accent"},
}
var typeNames = map[string]string{sources.SHA256: "Fingerprint", sources.Authentihash: "Authenticode", sources.Serial: "Serial", sources.Name: "Name", sources.File: "File name", sources.Publisher: "Publisher", sources.Domain: "Address"}

var deedNames = map[string][2]string{
	"session.created": {"Signed in", "connected.png"}, "session.revoked": {"Signed out by the Auth Center", "connected.png"}, "access.synced": {"Sent the admins to the Auth Center", "admins.png"},
	"admin.saved": {"Saved an admin", "admins.png"}, "staff.updated": {"Saved an admin", "admins.png"},
	"source.accepted": {"Accepted a source", "database.png"}, "source.refused": {"Left a refresh out", "database.png"}, "source.undone": {"Undid a refresh", "database.png"}, "source.off": {"Switched a source off", "database.png"}, "source.on": {"Switched a source on", "database.png"}, "source.refresh": {"Asked for a refresh", "database.png"},
	"threat.added": {"Added one of our own", "threats.svg"}, "threat.withdrawn": {"Withdrew a threat", "threats.svg"}, "threat.back": {"Put a threat back", "threats.svg"},
	"file.allowed": {"Allowed for everybody", "ok.png"}, "file.not-allowed": {"Stopped allowing a file", "ok.png"},
	"server.added": {"Added a server", "server.png"}, "server.key": {"Made a server's key new", "keys.svg"}, "server.withdrawn": {"Withdrew a server's key", "server.png"},
	// The same, under the names these had on 15 December 2026.
	"customer.added": {"Added a server", "server.png"}, "customer.withdrawn": {"Withdrew a server's key", "server.png"}, "feed-client.created": {"Added a server", "server.png"}, "feed-client.revoked": {"Withdrew a server's key", "server.png"},
	"list.paused": {"Paused publishing", "reports.png"}, "list.resumed": {"Resumed publishing", "reports.png"}, "list.skipped": {"Moved the release number on", "reports.png"},
	"key.pinned": {"Pinned the spare signing key", "keys.svg"}, "key.rotated": {"Changed the signing key", "keys.svg"}, "publisher.initialized": {"Made the first signing key", "keys.svg"},
}

var funcs = template.FuncMap{
	"n": thousands,
	"when": func(t any) string {
		if v := moment(t); v != nil {
			return v.In(Zone).Format("2006-01-02 15:04")
		}
		return "never"
	},
	"ago":   func(t any) string { return ago(moment(t)) },
	"until": func(t any) string { return until(moment(t)) },
	"kind":  func(k string) string { return kindNames[k][0] },
	"kindIcon": func(k string) string {
		if v := kindNames[k][1]; v != "" {
			return v
		}
		return "info.png"
	},
	"tone": func(level string) string { return levelTones[level] },
	"state": func(s string) map[string]string {
		return map[string]string{"Word": stateWords[s][0], "Tone": stateWords[s][1]}
	},
	"type": func(t string) string { return typeNames[t] },
	"deed": func(a string) map[string]string {
		v, ok := deedNames[a]
		if !ok {
			v = [2]string{capital(strings.NewReplacer(".", " ", "-", " ").Replace(a)), "events.png"}
		}
		return map[string]string{"Word": v[0], "Icon": v[1]}
	},
	"short": func(s string) string {
		if len(s) > 12 {
			return s[:12]
		}
		return s
	},
	"cut":     func(s string) string { return sources.Line(s, 60) },
	"capital": capital, "source": SourceName,
	"size": func(b any) string {
		v := float64(integer(b))
		if v >= 1<<20 {
			return strconv.FormatFloat(v/(1<<20), 'f', 1, 64) + " MB"
		}
		return strconv.FormatFloat(math.Max(v/1024, 1), 'f', 0, 64) + " KB"
	},
	"initials": func(name string) string {
		out := ""
		for _, w := range strings.FieldsFunc(name, func(r rune) bool { return r == ' ' || r == '.' || r == '@' || r == '-' || r == '_' }) {
			if out += strings.ToUpper(string([]rune(w)[:1])); len([]rune(out)) == 2 {
				break
			}
		}
		return out
	},
	"json": func(v any) (template.JS, error) {
		// For a <script type="application/json">, which no browser runs. Marshal
		// writes < > & as \u escapes, so nothing in it can end the element.
		b, err := json.Marshal(v)
		return template.JS(b), err
	},
	"dict": func(v ...any) (map[string]any, error) {
		m := map[string]any{}
		for i := 0; i+1 < len(v); i += 2 {
			k, ok := v[i].(string)
			if !ok {
				return nil, fmt.Errorf("dict: name expected")
			}
			m[k] = v[i+1]
		}
		return m, nil
	},
	"add": func(a, b int) int { return a + b },
}

func integer(v any) int64 {
	switch v := v.(type) {
	case int:
		return int64(v)
	case int64:
		return v
	case *int64:
		if v != nil {
			return *v
		}
	}
	return 0
}

// thousands writes 19494 as 19 494, with a space that does not break.
func thousands(v any) string {
	s := strconv.FormatInt(integer(v), 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		if s[i-1] != '-' {
			s = s[:i] + " " + s[i:]
		}
	}
	return s
}
func moment(v any) *time.Time {
	switch v := v.(type) {
	case time.Time:
		if v.IsZero() {
			return nil
		}
		return &v
	case *time.Time:
		return v
	}
	return nil
}
func span(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "a moment"
	case d < time.Hour:
		return count(int(d/time.Minute), "minute", "minutes")
	case d < 48*time.Hour:
		return count(int(d/time.Hour), "hour", "hours")
	}
	return count(int(d/(24*time.Hour)), "day", "days")
}
func ago(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return span(time.Since(*t)) + " ago"
}
func until(t *time.Time) string {
	if t == nil {
		return "never"
	}
	if d := time.Until(*t); d > 0 {
		return "in " + span(d)
	}
	return "now"
}

// Home

// lastBackup is when a copy last reached the other server, or nil when nobody
// asked to be told. A file that is missing or says nothing is a copy never made.
func (s *Server) lastBackup() *time.Time {
	if s.Auth.cfg.BackupStamp == "" {
		return nil
	}
	b, _ := os.ReadFile(s.Auth.cfg.BackupStamp)
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	if err != nil {
		t = time.Unix(0, 0)
	}
	return &t
}

type homeData struct {
	NoBackup          *time.Time
	List              *ListState
	Paused, Ready     bool
	Spare             bool
	Entries           int
	Kinds             []KindBar
	Sources           []SourceState
	Waiting           []SourceState
	Fresh, On, OnList int
	Servers, Fetched  int
	Recent            []RefreshRow
}

// KindBar is one bar of the chart: Width is out of 100.
type KindBar struct {
	KindCount
	Width float64
}

func (s *Server) home(w http.ResponseWriter, r *http.Request, p Principal) {
	ctx := r.Context()
	var d homeData
	if t := s.lastBackup(); t != nil && time.Since(*t) > 26*time.Hour {
		d.NoBackup = t
	}
	err := func() (err error) {
		if d.List, err = s.Store.List(ctx); err != nil {
			return err
		}
		if d.Paused, err = s.Store.Paused(ctx); err != nil {
			return err
		}
		if d.Ready = s.Publisher != nil; d.Ready {
			k, err := s.Store.Keys(ctx)
			if err != nil {
				return err
			}
			d.Spare = k.NextEpoch != 0
		}
		kinds, err := s.Store.ByKind(ctx)
		if err != nil {
			return err
		}
		most := 1
		for _, k := range kinds {
			most = max(most, k.Entries)
			d.Entries += k.Entries
		}
		for _, k := range kinds {
			width := float64(k.Entries) * 100 / float64(most)
			if k.Entries > 0 {
				// Enough to be seen beside twenty thousand.
				width = math.Max(width, 0.8)
			}
			d.Kinds = append(d.Kinds, KindBar{k, width})
		}
		if d.Sources, err = s.Store.SourceStates(ctx); err != nil {
			return err
		}
		for _, v := range d.Sources {
			if v.Waiting != nil && v.Enabled {
				d.Waiting = append(d.Waiting, v)
			}
			if v.Enabled {
				d.On++
			}
			if v.Fresh() {
				d.Fresh++
			}
		}
		if err = s.Store.DB.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE last_fetched_at>now()-interval '26 hours'),count(*) FILTER (WHERE last_release=(SELECT max(release) FROM threat_lists)) FROM servers WHERE revoked_at IS NULL`).Scan(&d.Servers, &d.Fetched, &d.OnList); err != nil {
			return err
		}
		d.Recent, err = s.Store.refreshes(ctx, `ORDER BY r.id DESC LIMIT 7`)
		return err
	}()
	if err != nil {
		s.broken(w, r, p, err)
		return
	}
	s.page(w, r, p, 200, Page{Title: "Home", View: "home", Nav: "home", Data: d})
}

// Threats

type threatsData struct {
	Filter  Filter
	List    []ThreatRow
	Total   int
	Pager   Pager
	Sources []SourceState
	Allowed []AllowedFile
}

// Pager is the links under a grid.
type Pager struct {
	From, To, Total int
	Previous, Next  string
	Pages           []PageLink
}
type PageLink struct {
	Label, To string
	Here      bool
}

func pager(page, size, total int, at func(int) string) Pager {
	pages := (total + size - 1) / size
	if pages <= 1 {
		return Pager{}
	}
	page = min(max(page, 1), pages)
	v := Pager{From: (page-1)*size + 1, To: min(page*size, total), Total: total}
	if page > 1 {
		v.Previous = at(page - 1)
	}
	if page < pages {
		v.Next = at(page + 1)
	}
	last := 0
	for i := 1; i <= pages; i++ {
		if i != 1 && i != pages && (i < page-1 || i > page+1) {
			continue
		}
		if i-last > 1 {
			v.Pages = append(v.Pages, PageLink{Label: "…"})
		}
		v.Pages = append(v.Pages, PageLink{strconv.Itoa(i), at(i), i == page})
		last = i
	}
	return v
}

func one(v string, of ...string) string {
	for _, o := range of {
		if v == o {
			return v
		}
	}
	return ""
}
func pageNumber(r *http.Request) int {
	n, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || n < 1 || n > 100000 {
		return 1
	}
	return n
}
func (s *Server) threats(w http.ResponseWriter, r *http.Request, p Principal) {
	q := r.URL.Query()
	d := threatsData{Filter: Filter{Q: sources.Line(q.Get("q"), 100), Kind: one(q.Get("kind"), sources.Malware, sources.Driver, sources.Certificate, sources.RemoteTool), Level: one(q.Get("level"), "critical", "high", "medium", "low"), State: one(q.Get("state"), "withdrawn", "left", "twice"), Page: pageNumber(r)}}
	if v := q.Get("source"); v == Own {
		d.Filter.Source = Own
	} else if _, ok := sources.ByID(v); ok {
		d.Filter.Source = v
	}
	var err error
	if d.List, d.Total, err = s.Store.Search(r.Context(), d.Filter); err == nil {
		if d.Sources, err = s.Store.SourceStates(r.Context()); err == nil {
			d.Allowed, err = s.Store.Allowed(r.Context())
		}
	}
	if err != nil {
		s.broken(w, r, p, err)
		return
	}
	d.Pager = pager(d.Filter.Page, PageSize, d.Total, d.Filter.Query)
	s.page(w, r, p, 200, Page{Title: "Threats", View: "threats", Nav: "threats", Data: d})
}

type threatData struct {
	T             ThreatRow
	Entries       []Entry
	Total         int
	Pager         Pager
	SourceOn      bool
	Signs         []Entry
	Prints        []Entry
	CanAllow      string
	CanAllowCount int
	Person        string
	Info          sources.Source
}

func (s *Server) threat(w http.ResponseWriter, r *http.Request, p Principal) {
	ctx := r.Context()
	id := r.PathValue("id")
	var d threatData
	var err error
	if d.T, d.Entries, d.Total, err = s.Store.Threat(ctx, id, pageNumber(r)); err == nil {
		err = s.Store.DB.QueryRow(ctx, `SELECT s.enabled,COALESCE((SELECT name FROM admins WHERE subject=$2),'') FROM sources s WHERE s.id=$1`, d.T.Source, firstNonEmpty(d.T.WithdrawnBy, d.T.CreatedBy)).Scan(&d.SourceOn, &d.Person)
	}
	if err != nil {
		s.broken(w, r, p, err)
		return
	}
	d.Info, _ = sources.ByID(d.T.Source)
	var can []string
	for _, e := range d.Entries {
		if e.Type == sources.SHA256 || e.Type == sources.Authentihash {
			d.Prints = append(d.Prints, e)
		} else {
			d.Signs = append(d.Signs, e)
		}
		if e.Type == sources.SHA256 && e.Withdrawn == nil && e.Good == "" && !e.Allowed {
			can = append(can, e.Value)
		}
	}
	// Allowing a whole threat is for a handful of files; a report with hundreds is
	// withdrawn instead.
	if d.Total <= MostEntries && len(can) > 0 {
		d.CanAllow, d.CanAllowCount = strings.Join(can, " "), len(can)
	}
	d.Pager = pager(pageNumber(r), MostEntries, d.Total, func(n int) string { return fmt.Sprintf("/threats/%s?page=%d", id, n) })
	s.page(w, r, p, 200, Page{Title: d.T.Name, View: "threat", Nav: "threats", Data: d})
}
func firstNonEmpty(v ...string) string {
	for _, x := range v {
		if x != "" {
			return x
		}
	}
	return ""
}

// Sources

func (s *Server) sourcesPage(w http.ResponseWriter, r *http.Request, p Principal) {
	list, err := s.Store.SourceStates(r.Context())
	if err != nil {
		s.broken(w, r, p, err)
		return
	}
	s.page(w, r, p, 200, Page{Title: "Sources", View: "sources", Nav: "sources", Data: list})
}

type sourceData struct {
	S       SourceState
	History []RefreshRow
	Show    *RefreshRow
	LeftOut []Changed
}

func (s *Server) source(w http.ResponseWriter, r *http.Request, p Principal) {
	id := r.PathValue("id")
	list, err := s.Store.SourceStates(r.Context())
	var d sourceData
	found := false
	for _, v := range list {
		if v.ID == id {
			d.S, found = v, true
		}
	}
	if err == nil && found {
		d.History, err = s.Store.refreshes(r.Context(), `WHERE r.source=$1 ORDER BY r.id DESC LIMIT 12`, id)
	}
	if err != nil {
		s.broken(w, r, p, err)
		return
	}
	if !found {
		s.page(w, r, p, 404, Page{Title: "Not found", View: "broken", Data: "There is no such source."})
		return
	}
	// What changed: the one waiting, or else the live one.
	if d.Show = d.S.Waiting; d.Show == nil {
		d.Show = d.S.Live
	}
	if d.Show != nil {
		for why, n := range d.Show.LeftOut {
			d.LeftOut = append(d.LeftOut, Changed{why, n})
		}
		sort.Slice(d.LeftOut, func(i, j int) bool {
			return d.LeftOut[i].Count > d.LeftOut[j].Count || d.LeftOut[i].Count == d.LeftOut[j].Count && d.LeftOut[i].Name < d.LeftOut[j].Name
		})
	}
	s.page(w, r, p, 200, Page{Title: d.S.Name, View: "source", Nav: "sources", Data: d})
}

// Check a fingerprint

type checked struct {
	SHA256 string
	Answer
	Note string
}
type checkData struct {
	Asked   string
	Answers []checked
	Wrong   string
}

func (s *Server) check(w http.ResponseWriter, r *http.Request, p Principal) {
	var d checkData
	if r.Method == "POST" {
		r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
		if r.Header.Get("Origin") != s.Auth.cfg.BaseURL || r.ParseForm() != nil || !same(p.CSRF, r.PostForm.Get("csrf")) {
			http.Error(w, "The page is too old. Go back, reload it and try again.", 403)
			return
		}
		d.Asked = r.PostForm.Get("sha256")
	} else if h := r.URL.Query().Get("sha256"); fingerprint.MatchString(h) {
		d.Asked = h
	}
	var ask []string
	seen := map[string]bool{}
	for _, h := range strings.FieldsFunc(strings.ToLower(d.Asked), func(r rune) bool { return strings.ContainsRune(" \t\r\n,;\"'", r) }) {
		if !fingerprint.MatchString(h) {
			if d.Wrong == "" {
				d.Wrong = sources.Line(h, 40) + " is not a fingerprint: 64 hexadecimal digits."
			}
			continue
		}
		if !seen[h] {
			seen[h] = true
			ask = append(ask, h)
		}
	}
	if len(ask) > MostLookups {
		d.Wrong, ask = "At most 1,000 at a time.", nil
	}
	if len(ask) > 0 {
		got, err := s.Store.Lookup(r.Context(), ask)
		if err != nil {
			s.broken(w, r, p, err)
			return
		}
		for _, h := range ask {
			c := checked{SHA256: h, Answer: got[h]}
			if g, ok := sources.OwnGoodFile(h); ok {
				c.Note = g.Name + ", " + g.Why
			}
			d.Answers = append(d.Answers, c)
		}
	}
	s.page(w, r, p, 200, Page{Title: "Check a fingerprint", View: "check", Nav: "check", Data: d})
}

// Servers

// NewKey is a key on the one page that shows it.
type NewKey struct {
	Server, Key string
	// Again: the server had a key, which ended when this one was made.
	Again bool
}
type serversData struct {
	List []VPNServer
	New  *NewKey
	Base string
}

func (s *Server) servers(w http.ResponseWriter, r *http.Request, p Principal) {
	s.serversPage(w, r, p, NewKey{})
}
func (s *Server) serversPage(w http.ResponseWriter, r *http.Request, p Principal, key NewKey) {
	list, err := s.Store.Servers(r.Context())
	if err != nil {
		s.broken(w, r, p, err)
		return
	}
	d := serversData{List: list, Base: s.Auth.cfg.BaseURL}
	if key.Key != "" {
		d.New = &key
	}
	s.page(w, r, p, 200, Page{Title: "Servers", View: "servers", Nav: "servers", Data: d})
}

// Admins

type adminsData struct {
	List   []Admin
	Access string
	Roles  [][2]string
}

func (s *Server) admins(w http.ResponseWriter, r *http.Request, p Principal) {
	list, err := s.Store.Admins(r.Context())
	if err != nil {
		s.broken(w, r, p, err)
		return
	}
	s.page(w, r, p, 200, Page{Title: "Admins", View: "admins", Nav: "admins", Data: adminsData{List: list, Access: s.Store.AccessStatus(context.WithoutCancel(r.Context()))}})
}

// Activity

type activityData struct {
	List  []Line
	Page  int
	Older bool
}

func (s *Server) activity(w http.ResponseWriter, r *http.Request, p Principal) {
	d := activityData{Page: pageNumber(r)}
	var err error
	if d.List, d.Older, err = s.Store.Activity(r.Context(), d.Page); err != nil {
		s.broken(w, r, p, err)
		return
	}
	s.page(w, r, p, 200, Page{Title: "Activity", View: "activity", Nav: "activity", Data: d})
}
