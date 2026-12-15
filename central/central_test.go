package central

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgxpool"
)

// testStore is a private schema, migrated as its owner and then used as the
// service uses it: by the role deploy/runtime-grants.sql describes, and with no
// more than that. A grant that is forgotten there fails here.
func testStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("CERATINE_TEST_DATABASE")
	if dsn == "" {
		t.Skip("set CERATINE_TEST_DATABASE or run scripts/test-central.sh for isolated PostgreSQL tests")
	}
	ctx := context.Background()
	root, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := "av_test_" + digest([]byte(randomToken()))[:16]
	if _, err = root.Exec(ctx, "CREATE SCHEMA "+schema+`; DO $$ BEGIN CREATE ROLE "ceratine-av"; EXCEPTION WHEN duplicate_object THEN NULL; END $$`); err != nil {
		t.Fatal(err)
	}
	open := func(role string) *Store {
		cfg, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		cfg.ConnConfig.RuntimeParams["search_path"] = schema
		if role != "" {
			cfg.ConnConfig.RuntimeParams["role"] = role
		}
		cfg.MaxConns = 4
		db, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return &Store{DB: db}
	}
	owner := open("")
	s := open("ceratine-av")
	owners.Store(s, owner)
	t.Cleanup(func() {
		owners.Delete(s)
		s.DB.Close()
		owner.DB.Close()
		_, _ = root.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
		root.Close()
	})
	if err = owner.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = owner.Migrate(ctx); err != nil {
		t.Fatal("repeat migration", err)
	}
	raw, err := os.ReadFile("../deploy/runtime-grants.sql")
	if err != nil {
		t.Fatal(err)
	}
	grants := regexp.MustCompile(`(?m)^.*ON DATABASE.*;$`).ReplaceAllString(string(raw), "")
	if _, err = owner.DB.Exec(ctx, strings.ReplaceAll(grants, "SCHEMA public", "SCHEMA "+schema)); err != nil {
		t.Fatal("grants", err)
	}
	if err = s.CheckSchema(ctx); err != nil {
		t.Fatal(err)
	}
	return s
}

var owners sync.Map

// asOwner does to the database what the service itself may not: turning back a
// clock in a row it can only add.
func asOwner(t *testing.T, s *Store, query string, args ...any) {
	t.Helper()
	owner, _ := owners.Load(s)
	if _, err := owner.(*Store).DB.Exec(context.Background(), query, args...); err != nil {
		t.Fatal(err)
	}
}
func grant(t *testing.T, s *Store, subject, role string) Principal {
	t.Helper()
	v := Admin{Subject: subject, Email: subject + "@example.test", Name: "Test " + subject, Role: role, Enabled: true}
	if e := s.SetAdmin(context.Background(), "test-operator", v); e != nil {
		t.Fatal(e)
	}
	return Principal{Admin: v, AuthTime: time.Now(), ACR: "2"}
}

type mockCenter struct {
	server                            *httptest.Server
	key                               *ecdsa.PrivateKey
	clientKey                         jose.JSONWebKey
	mu                                sync.Mutex
	claims                            map[string]any
	expectedVerifier, nonce, clientID string
	// challenge is what a browser brought to /authorize (browser_test.go).
	challenge        string
	issued           map[string]bool
	invalidAssertion bool
	people, ids      map[string]string
	badMapping       bool
}

func newMockCenter(t *testing.T, clientKey jose.JSONWebKey) *mockCenter {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	m := &mockCenter{key: key, clientKey: clientKey, clientID: "av-test", issued: map[string]bool{}, people: map[string]string{}, ids: map[string]string{}}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{"issuer": m.server.URL, "authorization_endpoint": m.server.URL + "/authorize", "token_endpoint": m.server.URL + "/token", "jwks_uri": m.server.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"ES256"}})
		case "/jwks":
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "test", Algorithm: "ES256", Use: "sig"}}})
		case "/token":
			r.ParseForm()
			assertion, e := jwt.ParseSigned(r.Form.Get("client_assertion"), []jose.SignatureAlgorithm{jose.ES256})
			var c jwt.Claims
			if e != nil || assertion.Claims(clientKey.Public(), &c) != nil || c.Validate(jwt.Expected{Issuer: m.clientID, Subject: m.clientID, AnyAudience: jwt.Audience{m.server.URL}, Time: time.Now()}) != nil || m.issued[c.ID] || c.Expiry == nil || time.Until(c.Expiry.Time()) > time.Minute || !m.verifies(r.Form.Get("code_verifier")) || r.Form.Get("grant_type") != "authorization_code" {
				m.invalidAssertion = true
				http.Error(w, "bad exchange", 400)
				return
			}
			m.issued[c.ID] = true
			claims := map[string]any{"iss": m.server.URL, "sub": "administrator", "aud": m.clientID, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "nonce": m.nonce, "sid": "device-one", "acr": "2", "auth_time": time.Now().Unix(), "email_verified": true}
			for k, v := range m.claims {
				if v == nil {
					delete(claims, k)
				} else {
					claims[k] = v
				}
			}
			raw := m.sign(claims, "JWT")
			if m.claims["forged"] == true {
				parts := strings.Split(raw, ".")
				parts[2] = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
				raw = strings.Join(parts, ".")
			}
			json.NewEncoder(w).Encode(map[string]string{"id_token": raw})
		case "/api/v1/access":
			raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			assertion, e := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
			var c jwt.Claims
			if e != nil || assertion.Claims(clientKey.Public(), &c) != nil || c.Validate(jwt.Expected{Issuer: m.clientID, Subject: m.clientID, AnyAudience: jwt.Audience{m.server.URL + "/api"}, Time: time.Now()}) != nil {
				http.Error(w, "bad report", 401)
				return
			}
			var body struct {
				Full   bool
				People []struct {
					Email        string
					ServerUserID string `json:"server_user_id"`
					Places       []map[string]string
				}
			}
			json.NewDecoder(r.Body).Decode(&body)
			result := []map[string]string{}
			if body.Full {
				m.people = map[string]string{}
			}
			for _, p := range body.People {
				if len(p.Places) != 1 || p.Places[0]["kind"] != "admin" {
					http.Error(w, "admins only", 400)
					return
				}
				sub := p.ServerUserID
				if sub == "" {
					// The real one keeps its own id for an address, and makes one for a new.
					if sub = m.ids[p.Email]; sub == "" {
						sub = "person-" + digest([]byte(p.Email))[:8]
					}
				}
				if m.badMapping {
					sub = "someone-else"
				}
				m.people[p.Email] = sub
				result = append(result, map[string]string{"email": p.Email, "sub": sub})
			}
			json.NewEncoder(w).Encode(map[string]any{"people": result})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(m.server.Close)
	return m
}
func (m *mockCenter) verifies(verifier string) bool {
	sum := sha256.Sum256([]byte(verifier))
	return verifier != "" && (verifier == m.expectedVerifier || m.challenge == base64.RawURLEncoding.EncodeToString(sum[:]))
}
func (m *mockCenter) sign(claims map[string]any, typ string) string {
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: m.key, KeyID: "test"}}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	raw, _ := jwt.Signed(signer).Claims(claims).Serialize()
	return raw
}

type harness struct {
	handler *Server
	s       *Store
	a       *Auth
	app     *httptest.Server
	m       *mockCenter
	client  *http.Client
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	s := testStore(t)
	keyPath := filepath.Join(t.TempDir(), "client.pem")
	if _, err := GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	key, err := LoadKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	m := newMockCenter(t, key)
	app := httptest.NewUnstartedServer(nil)
	cfg := Config{BaseURL: "http://" + app.Listener.Addr().String(), Issuer: m.server.URL, ClientID: m.clientID, KeyPath: keyPath}
	a, err := NewAuth(context.Background(), cfg, s)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.EnsureSources(context.Background()); err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(s, a, &Keeper{Store: s, Publisher: testPublisher(t, s), Transport: fakeSources(t)})
	if err != nil {
		t.Fatal(err)
	}
	app.Config.Handler = server.Handler()
	app.Start()
	t.Cleanup(app.Close)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &harness{handler: server, s: s, a: a, app: app, m: m, client: client}
}
func (h *harness) start(t *testing.T, fresh bool) (url.Values, string) {
	t.Helper()
	path := "/auth/start"
	if fresh {
		path += "?fresh=1"
	}
	resp, e := h.client.Get(h.app.URL + path)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 303 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("start: %d %s", resp.StatusCode, b)
	}
	u, _ := url.Parse(resp.Header.Get("Location"))
	q := u.Query()
	var under flow
	base, _ := url.Parse(h.app.URL)
	for _, c := range h.client.Jar.Cookies(base) {
		if c.Name == h.a.cookieName("flow") {
			if under, e = h.a.open(c.Value); e != nil {
				t.Fatal(e)
			}
		}
	}
	verifier, nonce := under.Verifier, under.Nonce
	if verifier == "" || strings.Contains(u.String(), verifier) {
		t.Fatal("the flow is not in the cookie, or the verifier left the house")
	}
	h.m.mu.Lock()
	h.m.expectedVerifier = verifier
	h.m.nonce = nonce
	h.m.mu.Unlock()
	sum := sha256.Sum256([]byte(verifier))
	if q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) || q.Get("code_challenge_method") != "S256" || q.Get("redirect_uri") != h.app.URL+"/auth/callback" {
		t.Fatal("bad authorization request")
	}
	return q, q.Get("state")
}
func (h *harness) finish(t *testing.T, state string) int {
	t.Helper()
	resp, e := h.client.Get(h.app.URL + "/auth/callback?code=code&state=" + url.QueryEscape(state) + "&iss=" + url.QueryEscape(h.m.server.URL))
	if e != nil {
		t.Fatal(e)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}
func (h *harness) login(t *testing.T) {
	t.Helper()
	_, state := h.start(t, false)
	if code := h.finish(t, state); code != 303 {
		t.Fatal("login failed", code)
	}
}
func (h *harness) principal(t *testing.T) Principal {
	t.Helper()
	u, _ := url.Parse(h.app.URL)
	for _, c := range h.client.Jar.Cookies(u) {
		if c.Name == h.a.cookieName("session") {
			p, e := h.s.Principal(context.Background(), c.Value)
			if e != nil {
				t.Fatal(e)
			}
			return p
		}
	}
	t.Fatal("session cookie missing")
	return Principal{}
}

func TestSignInAndBackchannel(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	grant(t, h.s, "administrator", "admin")
	grant(t, h.s, "reviewer", "reviewer")
	if _, err := h.s.Principal(ctx, "not-a-cookie"); err != ErrDenied {
		t.Fatal("bad session accepted")
	}
	cases := []struct {
		name   string
		claims map[string]any
	}{
		{"customer", map[string]any{"sub": "customer"}}, {"forged signature", map[string]any{"forged": true}}, {"issuer", map[string]any{"iss": "https://wrong.test"}}, {"audience", map[string]any{"aud": "other"}}, {"nonce", map[string]any{"nonce": "wrong"}}, {"expired", map[string]any{"exp": time.Now().Add(-time.Minute).Unix()}}, {"multi audience", map[string]any{"aud": []string{"av-test", "other"}}}, {"azp", map[string]any{"azp": "other"}}, {"no verification", map[string]any{"email_verified": false}}, {"future issued", map[string]any{"iat": time.Now().Add(time.Hour).Unix()}}, {"missing sid", map[string]any{"sid": nil}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.m.mu.Lock()
			h.m.claims = tc.claims
			h.m.mu.Unlock()
			_, state := h.start(t, false)
			if status := h.finish(t, state); status != 401 {
				t.Fatal(status)
			}
		})
	}
	h.m.mu.Lock()
	h.m.claims = nil
	h.m.mu.Unlock()
	_, state := h.start(t, false)
	if h.finish(t, "wrong-state") != 401 || h.finish(t, state) != 401 {
		t.Fatal("flow not single-use")
	}
	h.login(t)
	p := h.principal(t)
	if !p.Fresh() {
		t.Fatal("fresh admin missing")
	}
	q, state := h.start(t, true)
	if q.Get("max_age") != "0" || q.Get("prompt") != "login" {
		t.Fatal("fresh login not requested")
	}
	h.m.mu.Lock()
	h.m.claims = map[string]any{"sub": "reviewer"}
	h.m.mu.Unlock()
	if h.finish(t, state) != 401 {
		t.Fatal("step-up changed identity")
	}
	h.m.mu.Lock()
	h.m.claims = nil
	h.m.mu.Unlock()
	// Device-scoped logout must never fall back to every session of a person.
	_, err := h.s.DB.Exec(ctx, `INSERT INTO sessions VALUES($1,'administrator','device-two','csrf',now(),'2',now()+interval '1 hour',now())`, digest([]byte("second")))
	if err != nil {
		t.Fatal(err)
	}
	send := func(claims map[string]any) int {
		raw := h.m.sign(claims, "logout+jwt")
		resp, e := h.client.PostForm(h.app.URL+"/auth/backchannel-logout", url.Values{"logout_token": {raw}})
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	logout := func(jti, sid, sub string) map[string]any {
		return map[string]any{"iss": h.m.server.URL, "aud": h.m.clientID, "iat": time.Now().Unix(), "jti": jti, "sid": sid, "sub": sub, "events": map[string]any{logoutEvent: map[string]any{}}}
	}
	bad := logout("bad", "device-one", "administrator")
	bad["nonce"] = "id-token"
	if send(bad) != 400 {
		t.Fatal("ID token accepted as logout")
	}
	if send(logout("missing", "absent", "administrator")) != 204 {
		t.Fatal("absent sid failed")
	}
	var count int
	h.s.DB.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE subject='administrator'").Scan(&count)
	if count != 2 {
		t.Fatal("absent sid removed sessions", count)
	}
	one := logout("one", "device-one", "administrator")
	if send(one) != 204 || send(one) != 400 {
		t.Fatal("logout/replay")
	}
	h.s.DB.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE subject='administrator'").Scan(&count)
	if count != 1 {
		t.Fatal("other device affected")
	}
	if send(logout("all", "", "administrator")) != 204 {
		t.Fatal("subject logout")
	}
	h.s.DB.QueryRow(ctx, "SELECT count(*) FROM sessions").Scan(&count)
	if count != 0 {
		t.Fatal("subject sessions remain")
	}
	if h.m.invalidAssertion {
		t.Fatal("invalid private_key_jwt")
	}
}

func TestGuardsAccessReportAndDisabledAccount(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	grant(t, h.s, "administrator", "admin")
	grant(t, h.s, "reviewer", "reviewer")
	h.login(t)
	p := h.principal(t)
	post := func(action, origin, csrf string) int {
		req, _ := http.NewRequest("POST", h.app.URL+"/actions/"+action, strings.NewReader(url.Values{"csrf": {csrf}}.Encode()))
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, e := h.client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if post("admin-sync", "https://evil.test", p.CSRF) != 403 || post("admin-sync", "null", p.CSRF) != 403 || post("admin-sync", h.app.URL, "bad") != 403 {
		t.Fatal("CSRF bypass")
	}
	if post("admin-sync", h.app.URL, p.CSRF) != 303 {
		t.Fatal("access report failed")
	}
	if h.s.AccessStatus(ctx) != "synced" || len(h.m.people) != 2 {
		t.Fatal("mapping status")
	}
	h.m.mu.Lock()
	h.m.badMapping = true
	h.m.mu.Unlock()
	if h.a.SyncAccess(ctx, p.Subject) == nil {
		t.Fatal("mismatched subject accepted")
	}
	if err := h.s.SetAdmin(ctx, "operator", Admin{Subject: "reviewer", Email: "reviewer@example.test", Name: "Test reviewer", Role: "reviewer", Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if h.s.AccessStatus(ctx) != "pending" {
		t.Fatal("a change was not marked as untold")
	}
	h.m.mu.Lock()
	h.m.badMapping = false
	h.m.mu.Unlock()
	if err := h.a.SyncAccess(ctx, p.Subject); err != nil {
		t.Fatal(err)
	}
	if len(h.m.people) != 1 {
		t.Fatal("a disabled admin is still mapped")
	}
	h.m.mu.Lock()
	h.m.claims = map[string]any{"sub": "reviewer"}
	h.m.mu.Unlock()
	_, state := h.start(t, false)
	if h.finish(t, state) != 401 {
		t.Fatal("disabled account signed in")
	}
	if err := h.s.SetAdmin(ctx, "operator", Admin{Subject: "administrator", Email: "administrator@example.test", Name: "Test administrator", Role: "admin", Enabled: false}); err == nil {
		t.Fatal("last administrator removed")
	}
	req, _ := http.NewRequest("GET", h.app.URL+"/", nil)
	req.Host = "evil.test"
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 421 {
		t.Fatal("foreign host accepted")
	}
	h.m.mu.Lock()
	h.m.claims = nil
	h.m.mu.Unlock()
	if post("logout", h.app.URL, p.CSRF) != 303 {
		t.Fatal("logout failed")
	}
	if _, err := h.s.Principal(ctx, sessionCookie(h)); err != ErrDenied {
		t.Fatal("logout session remains")
	}
}
func sessionCookie(h *harness) string {
	u, _ := url.Parse(h.app.URL)
	for _, c := range h.client.Jar.Cookies(u) {
		if c.Name == h.a.cookieName("session") {
			return c.Value
		}
	}
	return ""
}

func TestConfigAndKeyBoundaries(t *testing.T) {
	for _, raw := range []string{"http://example.com", "https://user:secret@example.com", "https://example.com/", "https://example.com?x=1", "http://localhost"} {
		if validOrigin(raw) {
			t.Fatal("unsafe origin", raw)
		}
	}
	for _, raw := range []string{"https://av.ceratine.com", "http://127.0.0.1:9005", "http://[::1]:9005"} {
		if !validOrigin(raw) {
			t.Fatal(raw)
		}
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	if _, e := GenerateKey(path); e != nil {
		t.Fatal(e)
	}
	if _, e := GenerateKey(path); e == nil {
		t.Fatal("existing key overwritten")
	}
	os.Chmod(path, 0644)
	if _, e := LoadKey(path); e == nil {
		t.Fatal("public private key accepted")
	}
	link := path + ".link"
	os.Chmod(path, 0600)
	os.Symlink(path, link)
	if _, e := LoadKey(link); e == nil {
		t.Fatal("symlink accepted")
	}
}

func TestAnonymousAdminLoginBoundary(t *testing.T) {
	h := newHarness(t)
	forbidden := []string{"<nav", "<aside", "Threat", "threat", "Sources", "Customers", "Activity", "ANTIVIRUS", "Staff", "staff", "/assets/app.css", "/assets/app.js"}
	for _, path := range []string{"/login", "/auth/callback?code=invalid&state=invalid"} {
		resp, err := h.client.Get(h.app.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		want := 200
		if strings.HasPrefix(path, "/auth/") {
			want = 401
		}
		if resp.StatusCode != want || !strings.Contains(string(body), "Admin sign-in") {
			t.Fatalf("%s: status %d", path, resp.StatusCode)
		}
		for _, text := range forbidden {
			if strings.Contains(string(body), text) {
				t.Fatalf("anonymous %s exposes %q", path, text)
			}
		}
	}
	for _, path := range []string{"/", "/threats", "/threats/own:private", "/sources", "/sources/eset", "/check", "/customers", "/admins", "/activity", "/assets/app.css", "/assets/app.js", "/assets/icons/threats.svg", "/api/sources", "/api/v1/threat-list"} {
		resp, err := h.client.Get(h.app.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		want := 303
		if strings.HasPrefix(path, "/api/") {
			want = 401
		}
		if resp.StatusCode != want {
			t.Fatalf("anonymous %s status %d", path, resp.StatusCode)
		}
		for _, text := range forbidden {
			if strings.Contains(string(body), text) {
				t.Fatalf("anonymous %s exposes %q", path, text)
			}
		}
	}
	// A caller accidentally rendering an internal view without a principal must
	// still receive only the standalone sign-in document.
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	h.handler.page(w, r, Principal{}, 200, Page{Title: "Private threats", View: "home", Nav: "home"})
	if strings.Contains(w.Body.String(), "Private threats") || strings.Contains(w.Body.String(), "<nav") {
		t.Fatal("anonymous render exposes the site")
	}
}
