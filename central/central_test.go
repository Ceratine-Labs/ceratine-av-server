package central

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgxpool"
)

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
	if _, err = root.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.MaxConns = 4
	db, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := &Store{db}
	t.Cleanup(func() { db.Close(); _, _ = root.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); root.Close() })
	if err = s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = s.Migrate(ctx); err != nil {
		t.Fatal("repeat migration", err)
	}
	if err = s.CheckSchema(ctx); err != nil {
		t.Fatal(err)
	}
	return s
}
func fixtureData(t *testing.T) ([]byte, []Fixture) {
	t.Helper()
	b, e := os.ReadFile("../engine/testdata/semantics-v1/rules/exact.json")
	if e != nil {
		t.Fatal(e)
	}
	return b, []Fixture{{"benign marker", base64.StdEncoding.EncodeToString([]byte("CERATINE")), []string{"Exact"}}, {"clean sample", base64.StdEncoding.EncodeToString([]byte("ordinary text")), []string{}}}
}
func realValidator(t *testing.T) NativeValidator {
	t.Helper()
	path := os.Getenv("CERATINE_TEST_WORKER")
	if path == "" {
		t.Skip("CERATINE_TEST_WORKER required")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	return NativeValidator{path, digest(b)}
}
func grant(t *testing.T, s *Store, subject, role string) Principal {
	t.Helper()
	v := Staff{Subject: subject, Email: subject + "@example.test", Name: "Test " + subject, Role: role, Enabled: true}
	if e := s.SetStaff(context.Background(), "test-operator", v); e != nil {
		t.Fatal(e)
	}
	return Principal{Staff: v, AuthTime: time.Now(), ACR: "2"}
}
func approve(t *testing.T, s *Store, hash string) {
	t.Helper()
	a, e := s.Artifact(context.Background(), hash)
	if e != nil {
		t.Fatal(e)
	}
	for _, i := range a.Items {
		if e = s.Review(context.Background(), "reviewer", i.Fingerprint, "approved", "Original benign test fixture; permission and notice reviewed."); e != nil {
			t.Fatal(e)
		}
	}
}

func TestCatalogueReviewAndRelease(t *testing.T) {
	s := testStore(t)
	v := realValidator(t)
	ctx := context.Background()
	p := grant(t, s, "administrator", "admin")
	rules, fixtures := fixtureData(t)
	hash, err := s.Stage(ctx, v, p.Subject, "Original marker v1", rules, fixtures)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Artifact(ctx, hash)
	if err != nil || a.Validation == nil || !a.Validation.Passed || len(a.Items) != 2 {
		t.Fatalf("stage: %+v %v", a.Validation, err)
	}
	if _, err = s.Promote(ctx, p, hash, v.BuildID(), "Before review"); err == nil {
		t.Fatal("unreviewed release approved")
	}
	approve(t, s, hash)
	stale := p
	stale.AuthTime = time.Now().Add(-10 * time.Minute)
	if _, err = s.Promote(ctx, stale, hash, v.BuildID(), "Stale identity"); err == nil {
		t.Fatal("stale authentication accepted")
	}
	weak := p
	weak.ACR = "1"
	if _, err = s.Promote(ctx, weak, hash, v.BuildID(), "No second factor"); err == nil {
		t.Fatal("weak authentication accepted")
	}
	reviewer := p
	reviewer.Role = "reviewer"
	if _, err = s.Promote(ctx, reviewer, hash, v.BuildID(), "Reviewer publish"); err == nil {
		t.Fatal("reviewer published")
	}
	if _, err = s.Promote(ctx, p, hash, "another-build", "Wrong worker build"); err == nil {
		t.Fatal("other engine's evidence accepted")
	}
	seq, err := s.Promote(ctx, p, hash, v.BuildID(), "Reviewed initial marker release")
	if err != nil {
		t.Fatal(err)
	}
	sameHash, err := s.Stage(ctx, v, p.Subject, "Duplicate", rules, fixtures)
	if err != nil || sameHash != hash {
		t.Fatal("dedup", err)
	}
	var count int
	s.DB.QueryRow(ctx, "SELECT count(*) FROM catalogue_items").Scan(&count)
	if count != 2 {
		t.Fatal("duplicate catalogue rows", count)
	}
	changed := bytes.Replace(rules, []byte(`"revision": "design-v1"`), []byte(`"revision": "design-v2"`), 1)
	updated, err := s.Stage(ctx, v, p.Subject, "Source revision v2", changed, fixtures)
	if err != nil {
		t.Fatal(err)
	}
	a, err = s.Artifact(ctx, updated)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range a.Items {
		if i.State != "review" || i.Change != "changed" {
			t.Fatalf("changed source inherited approval: %+v", i)
		}
	}
	if _, err = s.Promote(ctx, p, updated, v.BuildID(), "Without new review"); err == nil {
		t.Fatal("new provenance bypassed review")
	}
	approve(t, s, updated)
	seq2, err := s.Promote(ctx, p, updated, v.BuildID(), "Reviewed source update")
	if err != nil || seq2 <= seq {
		t.Fatal("update promote", err)
	}
	failed := append([]Fixture{}, fixtures...)
	failed[0].Matches = []string{"WrongRule"}
	if err = s.ReplaceTests(ctx, p.Subject, updated, failed); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Promote(ctx, p, updated, v.BuildID(), "Before retesting"); err == nil {
		t.Fatal("changed suite retained validation")
	}
	if err = s.Validate(ctx, v, p.Subject, updated); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Promote(ctx, p, updated, v.BuildID(), "Failed tests"); err == nil {
		t.Fatal("failed tests permitted release")
	}
	if err = s.ReplaceTests(ctx, p.Subject, updated, fixtures); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Promote(ctx, p, updated, v.BuildID(), "Restored old test suite"); err == nil {
		t.Fatal("restoring old tests reused an old pass")
	}
	if err = s.Validate(ctx, v, p.Subject, updated); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(ctx, "UPDATE validations SET created_at=now()-interval '25 hours' WHERE artifact_hash=$1", updated); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Promote(ctx, p, updated, v.BuildID(), "Stale evidence"); err == nil {
		t.Fatal("stale tests accepted")
	}
	if err = s.Validate(ctx, v, p.Subject, updated); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(ctx, "UPDATE catalogue_items SET reviewed_at=now()-interval '8 days' WHERE fingerprint IN (SELECT fingerprint FROM artifact_items WHERE artifact_hash=$1)", updated); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Promote(ctx, p, updated, v.BuildID(), "Stale review"); err == nil {
		t.Fatal("stale review accepted")
	}
	if err = s.Revoke(ctx, p, seq2, "Withdraw test approval"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(ctx, "UPDATE releases SET created_at=now()-interval '8 days',expires_at=now()-interval '1 day' WHERE sequence=$1", seq); err != nil {
		t.Fatal(err)
	}
	releases, err := s.Releases(ctx)
	if err != nil || len(releases) != 2 || releases[0].State != "revoked" || releases[1].State != "expired" {
		t.Fatalf("history %+v %v", releases, err)
	}
	audits, err := s.Audits(ctx)
	if err != nil || len(audits) < 10 {
		t.Fatal("audit missing", err)
	}
}

type interruptedValidator struct {
	build  string
	cancel context.CancelFunc
}

func (v interruptedValidator) BuildID() string { return v.build }
func (v interruptedValidator) Validate(ctx context.Context, _ []byte, _ []Fixture) ([]CaseResult, error) {
	v.cancel()
	return nil, ctx.Err()
}
func TestInterruptedValidationAndWithdrawnReview(t *testing.T) {
	s := testStore(t)
	v := realValidator(t)
	ctx := context.Background()
	p := grant(t, s, "administrator", "admin")
	rules, fixtures := fixtureData(t)
	hash, e := s.Stage(ctx, v, p.Subject, "Cancellation fixture", rules, fixtures)
	if e != nil {
		t.Fatal(e)
	}
	approve(t, s, hash)
	c, cancel := context.WithCancel(ctx)
	_ = s.Validate(c, interruptedValidator{v.BuildID(), cancel}, p.Subject, hash)
	if _, e = s.Promote(ctx, p, hash, v.BuildID(), "After cancellation"); e == nil {
		t.Fatal("interrupted retest reused old pass")
	}
	if e = s.Validate(ctx, v, p.Subject, hash); e != nil {
		t.Fatal(e)
	}
	seq, e := s.Promote(ctx, p, hash, v.BuildID(), "Fresh successful retest")
	if e != nil {
		t.Fatal(e)
	}
	a, e := s.Artifact(ctx, hash)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Review(ctx, "reviewer", a.Items[0].Fingerprint, "rejected", "Permission withdrawn"); e != nil {
		t.Fatal(e)
	}
	r, e := s.Releases(ctx)
	if e != nil || len(r) != 1 || r[0].Sequence != seq || r[0].State != "revoked" {
		t.Fatal("withdrawal left approval live", e)
	}
	changed := v
	changed.Build = strings.Repeat("0", 64)
	if _, e = changed.Validate(ctx, rules, fixtures); e == nil {
		t.Fatal("changed worker accepted")
	}
}

type mockCenter struct {
	server                            *httptest.Server
	key                               *ecdsa.PrivateKey
	clientKey                         jose.JSONWebKey
	mu                                sync.Mutex
	claims                            map[string]any
	expectedVerifier, nonce, clientID string
	issued                            map[string]bool
	invalidAssertion                  bool
	people                            map[string]string
	badMapping                        bool
}

func newMockCenter(t *testing.T, clientKey jose.JSONWebKey) *mockCenter {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	m := &mockCenter{key: key, clientKey: clientKey, clientID: "av-test", issued: map[string]bool{}, people: map[string]string{}}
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
			if e != nil || assertion.Claims(clientKey.Public(), &c) != nil || c.Validate(jwt.Expected{Issuer: m.clientID, Subject: m.clientID, AnyAudience: jwt.Audience{m.server.URL}, Time: time.Now()}) != nil || m.issued[c.ID] || c.Expiry == nil || time.Until(c.Expiry.Time()) > time.Minute || r.Form.Get("code_verifier") != m.expectedVerifier || r.Form.Get("grant_type") != "authorization_code" {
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
			if !body.Full {
				http.Error(w, "full required", 400)
				return
			}
			result := []map[string]string{}
			m.people = map[string]string{}
			for _, p := range body.People {
				if len(p.Places) != 1 || p.Places[0]["kind"] != "admin" {
					http.Error(w, "staff only", 400)
					return
				}
				sub := p.ServerUserID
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

func newHarness(t *testing.T) *harness { return newPublishingHarness(t, false) }
func newPublishingHarness(t *testing.T, publishing bool) *harness {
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
	server, err := NewServer(s, a, realValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	if publishing {
		server.Publisher = testPublisher(t, s)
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
	var verifier, nonce string
	if e = h.s.DB.QueryRow(context.Background(), "SELECT verifier,nonce FROM auth_flows WHERE state=$1", q.Get("state")).Scan(&verifier, &nonce); e != nil {
		t.Fatal(e)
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

func TestStaffOIDCAndBackchannel(t *testing.T) {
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

func TestHTTPGuardsStaffSyncAndDisabledAccount(t *testing.T) {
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
	if post("sync", "https://evil.test", p.CSRF) != 403 || post("sync", h.app.URL, "bad") != 403 {
		t.Fatal("CSRF bypass")
	}
	if post("sync", h.app.URL, p.CSRF) != 303 {
		t.Fatal("staff sync failed")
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
	if err := h.s.SetStaff(ctx, "operator", Staff{Subject: "reviewer", Email: "reviewer@example.test", Name: "Test reviewer", Role: "reviewer", Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if h.s.AccessStatus(ctx) != "pending" {
		t.Fatal("staff change sync not marked pending")
	}
	h.m.mu.Lock()
	h.m.badMapping = false
	h.m.mu.Unlock()
	if err := h.a.SyncAccess(ctx, p.Subject); err != nil {
		t.Fatal(err)
	}
	if len(h.m.people) != 1 {
		t.Fatal("disabled staff still mapped")
	}
	h.m.mu.Lock()
	h.m.claims = map[string]any{"sub": "reviewer"}
	h.m.mu.Unlock()
	_, state := h.start(t, false)
	if h.finish(t, state) != 401 {
		t.Fatal("disabled account signed in")
	}
	if err := h.s.SetStaff(ctx, "operator", Staff{Subject: "administrator", Email: "administrator@example.test", Name: "Test administrator", Role: "admin", Enabled: false}); err == nil {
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

func TestStaffHTTPWorkflow(t *testing.T) {
	h := newHarness(t)
	grant(t, h.s, "administrator", "admin")
	h.login(t)
	p := h.principal(t)
	rules, fixtures := fixtureData(t)
	var b bytes.Buffer
	form := multipart.NewWriter(&b)
	form.WriteField("csrf", p.CSRF)
	form.WriteField("label", "Original marker <script>alert(1)</script>")
	f, _ := form.CreateFormFile("rules", "rules.json")
	f.Write(rules)
	f, _ = form.CreateFormFile("fixtures", "fixtures.json")
	f.Write(canonical(fixtures))
	form.Close()
	req, _ := http.NewRequest("POST", h.app.URL+"/actions/stage", &b)
	req.Header.Set("Content-Type", form.FormDataContentType())
	req.Header.Set("Origin", h.app.URL)
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 303 {
		t.Fatalf("stage HTTP: %d %s", resp.StatusCode, body)
	}
	resp, err = h.client.Get(h.app.URL + resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || bytes.Contains(body, []byte("<script>alert(1)</script>")) || !bytes.Contains(body, []byte("Rule &amp; commercial rights checked")) || resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatal("artifact page escaped content/guards")
	}
	for _, path := range []string{"/", "/releases", "/staff", "/audit", "/api/artifacts", "/api/releases"} {
		resp, err = h.client.Get(h.app.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d", path, resp.StatusCode)
		}
	}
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

// Optional real browser check is run only by the explicit screenshot command.
// Its local test double never contacts Auth Center or any production service.
func TestBrowserScreens(t *testing.T) {
	script := os.Getenv("CERATINE_AV_BROWSER_SCRIPT")
	if script == "" {
		t.Skip("optional browser smoke")
	}
	h := newPublishingHarness(t, true)
	grant(t, h.s, "administrator", "admin")
	h.login(t)
	rules, fixtures := fixtureData(t)
	v := realValidator(t)
	ctx := context.Background()
	hash, e := h.s.Stage(ctx, v, "administrator", "Ceratine marker · reviewed fixture", rules, fixtures)
	if e != nil {
		t.Fatal(e)
	}
	approve(t, h.s, hash)
	if _, e = h.s.Publish(ctx, h.principal(t), hash, v.BuildID(), "Reviewed benign acceptance fixture", h.handler.Publisher); e != nil {
		t.Fatal(e)
	}
	// Cookie is an ephemeral fake-staff test session, passed through stdin only.
	cmd := exec.Command("node", script)
	cmd.Stdin = strings.NewReader(string(canonical(map[string]string{"url": h.app.URL, "cookie": sessionCookie(h), "cookie_name": h.a.cookieName("session"), "artifact": hash})))
	out, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatalf("browser: %v\n%s", e, out)
	}
	t.Log(string(out))
}

func TestAnonymousAdminLoginBoundary(t *testing.T) {
	h := newHarness(t)
	forbidden := []string{"<nav", "<aside", "Definitions", "Releases", "Activity", "ANTIVIRUS", "Staff", "staff", "/assets/app.css", "/assets/app.js"}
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
	for _, path := range []string{"/", "/releases", "/staff", "/audit", "/artifacts/private", "/assets/app.css", "/assets/app.js", "/api/artifacts", "/api/releases"} {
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
	h.handler.render(w, Page{Title: "Private catalogue", View: "catalogue"}, 200)
	if strings.Contains(w.Body.String(), "Private catalogue") || strings.Contains(w.Body.String(), "Definitions") {
		t.Fatal("anonymous render exposes app shell")
	}
}
