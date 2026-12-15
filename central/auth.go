package central

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	oidc "github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const logoutEvent = "http://schemas.openid.net/event/backchannel-logout"

type Auth struct {
	loginFailure                 func(http.ResponseWriter)
	cfg                          Config
	store                        *Store
	client                       *http.Client
	key                          jose.JSONWebKey
	verifier                     *oidc.IDTokenVerifier
	keys                         *oidc.RemoteKeySet
	authorize, token, endSession string
	flows                        cipher.AEAD
}

type boundedTransport struct {
	base   http.RoundTripper
	origin string
}

func (t boundedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme+"://"+r.URL.Host != t.origin {
		return nil, errors.New("Auth Center endpoint origin mismatch")
	}
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, (256<<10)+1))
	resp.Body.Close()
	if err != nil || len(b) > 256<<10 {
		return nil, errors.New("Auth Center response unavailable or too large")
	}
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return resp, nil
}
func NewAuth(ctx context.Context, cfg Config, store *Store) (*Auth, error) {
	if !validOrigin(cfg.Issuer) || !validOrigin(cfg.BaseURL) {
		return nil, errors.New("invalid Auth Center origin")
	}
	key, err := LoadKey(cfg.KeyPath)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: boundedTransport{http.DefaultTransport, cfg.Issuer}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("Auth Center redirect refused") }}
	ctx = oidc.ClientContext(ctx, client)
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, errors.New("Auth Center discovery unavailable")
	}
	var metadata struct {
		Issuer     string `json:"issuer"`
		Authorize  string `json:"authorization_endpoint"`
		Token      string `json:"token_endpoint"`
		JWKS       string `json:"jwks_uri"`
		EndSession string `json:"end_session_endpoint"`
	}
	if err = provider.Claims(&metadata); err != nil {
		return nil, err
	}
	for _, raw := range []string{metadata.Authorize, metadata.Token, metadata.JWKS} {
		u, e := url.Parse(raw)
		if e != nil || u.Scheme+"://"+u.Host != cfg.Issuer || u.User != nil || u.Fragment != "" {
			return nil, errors.New("Auth Center endpoint origin mismatch")
		}
	}
	if metadata.EndSession != "" {
		u, e := url.Parse(metadata.EndSession)
		if e != nil || u.Scheme+"://"+u.Host != cfg.Issuer || u.User != nil {
			return nil, errors.New("invalid end-session endpoint")
		}
	}
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), client), metadata.JWKS)
	return &Auth{flows: flowSeal(), cfg: cfg, store: store, client: client, key: key, verifier: oidc.NewVerifier(cfg.Issuer, keys, &oidc.Config{ClientID: cfg.ClientID, SupportedSigningAlgs: []string{"ES256"}}), keys: keys, authorize: metadata.Authorize, token: metadata.Token, endSession: metadata.EndSession}, nil
}
func (a *Auth) assertion(aud string) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: a.key}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return "", err
	}
	now := time.Now()
	return jwt.Signed(signer).Claims(jwt.Claims{Issuer: a.cfg.ClientID, Subject: a.cfg.ClientID, Audience: jwt.Audience{aud}, IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Minute)), ID: randomToken()}).Serialize()
}
func (a *Auth) cookieName(kind string) string {
	if strings.HasPrefix(a.cfg.BaseURL, "https://") {
		return "__Host-ceratine-av-" + kind
	}
	return "ceratine-av-" + kind
}
func (a *Auth) cookie(w http.ResponseWriter, kind, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: a.cookieName(kind), Value: value, Path: "/", HttpOnly: true, Secure: strings.HasPrefix(a.cfg.BaseURL, "https://"), SameSite: http.SameSiteLaxMode, MaxAge: age})
}
func same(a, b string) bool {
	return len(a) > 0 && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
func (a *Auth) Start(w http.ResponseWriter, r *http.Request) {
	if iss := r.URL.Query().Get("iss"); iss != "" && iss != a.cfg.Issuer {
		http.Error(w, "Invalid sign-in issuer", 400)
		return
	}
	// No user-supplied redirect is consumed. Every successful login lands here.
	subject := ""
	if r.URL.Query().Get("fresh") == "1" {
		p, err := a.principal(r)
		if err != nil {
			http.Error(w, "Sign in first", 401)
			return
		}
		subject = p.Subject
	}
	state, nonce, verifier := randomToken(), randomToken(), randomToken()
	draft := r.URL.Query().Get("draft")
	if len(draft) != 43 || subject == "" {
		draft = ""
	}
	token := a.seal(flow{state, nonce, verifier, subject, draft, time.Now().Add(5 * time.Minute).Unix()})
	a.cookie(w, "flow", token, 300)
	u, _ := url.Parse(a.authorize)
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", a.cfg.ClientID)
	q.Set("redirect_uri", a.cfg.BaseURL+"/auth/callback")
	q.Set("scope", "openid email profile")
	q.Set("state", state)
	q.Set("nonce", nonce)
	h := sha256.Sum256([]byte(verifier))
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(h[:]))
	q.Set("code_challenge_method", "S256")
	q.Set("acr_values", "2")
	if subject != "" {
		q.Set("max_age", "0")
		q.Set("prompt", "login")
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}
func (a *Auth) Callback(w http.ResponseWriter, r *http.Request) {
	stage := "flow_cookie"
	fail := func() {
		// Fixed stage names only: never log callback URLs, codes, tokens or cookies.
		log.Printf("Admin sign-in failed: stage=%s", stage)
		if a.loginFailure != nil {
			a.loginFailure(w)
			return
		}
		http.Error(w, "Admin sign-in could not be completed. Please try again.", http.StatusUnauthorized)
	}
	c, err := r.Cookie(a.cookieName("flow"))
	if err != nil || len(c.Value) > 2048 {
		fail()
		return
	}
	stage = "flow_validation"
	a.cookie(w, "flow", "", -1)
	under, err := a.open(c.Value)
	nonce, verifier, expectedSubject := under.Nonce, under.Verifier, under.Subject
	q := r.URL.Query()
	if err != nil || !same(under.State, q.Get("state")) || q.Get("error") != "" || q.Get("code") == "" || len(q.Get("code")) > 2048 || (q.Has("iss") && q.Get("iss") != a.cfg.Issuer) {
		fail()
		return
	}
	stage = "client_assertion"
	assertion, err := a.assertion(a.cfg.Issuer)
	if err != nil {
		fail()
		return
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {a.cfg.BaseURL + "/auth/callback"}, "code_verifier": {verifier}, "client_id": {a.cfg.ClientID}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion}}
	req, _ := http.NewRequestWithContext(r.Context(), "POST", a.token, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	stage = "token_request"
	resp, err := a.client.Do(req)
	if err != nil {
		fail()
		return
	}
	defer resp.Body.Close()
	stage = "token_response"
	var tokens struct {
		IDToken string `json:"id_token"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&tokens) != nil || len(tokens.IDToken) > 16384 {
		fail()
		return
	}
	stage = "token_signature"
	token, err := a.verifier.Verify(r.Context(), tokens.IDToken)
	if err != nil {
		fail()
		return
	}
	stage = "token_claims"
	var claims struct {
		AZP           string `json:"azp"`
		SID           string `json:"sid"`
		AuthTime      int64  `json:"auth_time"`
		ACR           string `json:"acr"`
		EmailVerified bool   `json:"email_verified"`
	}
	if token.Claims(&claims) != nil || !same(nonce, token.Nonce) || token.Subject == "" || len(token.Subject) > 255 || claims.SID == "" || len(claims.SID) > 255 || !claims.EmailVerified || token.IssuedAt.IsZero() || token.IssuedAt.After(time.Now().Add(time.Minute)) || time.Since(token.IssuedAt) > 5*time.Minute || (len(token.Audience) > 1 && claims.AZP != a.cfg.ClientID) || (claims.AZP != "" && claims.AZP != a.cfg.ClientID) || claims.AuthTime <= 0 || time.Unix(claims.AuthTime, 0).After(time.Now().Add(time.Minute)) {
		fail()
		return
	}
	stage = "fresh_identity"
	if expectedSubject != "" && (expectedSubject != token.Subject || claims.ACR != "2" || time.Since(time.Unix(claims.AuthTime, 0)) > time.Minute) {
		fail()
		return
	}
	stage = "session_transaction"
	session, csrf := randomToken(), randomToken()
	tx, err := a.store.DB.Begin(r.Context())
	if err != nil {
		fail()
		return
	}
	defer tx.Rollback(r.Context())
	// The subject must be explicitly granted locally. No first-user bootstrap,
	// email-domain shortcut, customer provisioning or account auto-creation.
	stage = "admin_grant"
	var enabled bool
	err = tx.QueryRow(r.Context(), `SELECT enabled FROM admins WHERE subject=$1 FOR UPDATE`, token.Subject).Scan(&enabled)
	if err != nil || !enabled {
		fail()
		return
	}
	stage = "session_rotation"
	if old, e := r.Cookie(a.cookieName("session")); e == nil {
		if _, err = tx.Exec(r.Context(), `DELETE FROM sessions WHERE token_hash=$1`, digest([]byte(old.Value))); err != nil {
			fail()
			return
		}
	}
	// Keep at most ten sessions per person; oldest ones are retired on login.
	_, err = tx.Exec(r.Context(), `DELETE FROM sessions WHERE token_hash IN (SELECT token_hash FROM sessions WHERE subject=$1 ORDER BY created_at DESC OFFSET 9)`, token.Subject)
	if err != nil {
		fail()
		return
	}
	stage = "session_insert"
	_, err = tx.Exec(r.Context(), `INSERT INTO sessions(token_hash,subject,sid,csrf,auth_time,acr,expires_at) VALUES($1,$2,$3,$4,$5,$6,now()+interval '8 hours')`, digest([]byte(session)), token.Subject, claims.SID, csrf, time.Unix(claims.AuthTime, 0), claims.ACR)
	if err != nil || audit(r.Context(), tx, token.Subject, "session.created", claims.SID, "") != nil || tx.Commit(r.Context()) != nil {
		fail()
		return
	}
	a.cookie(w, "session", session, 8*3600)
	dest := "/"
	if under.Draft != "" {
		// Back to the form they sent, on the page they sent it from.
		if d, e := a.store.Draft(r.Context(), token.Subject, under.Draft); e == nil {
			dest = d.Path + "?draft=" + under.Draft
		}
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

// flow is a sign-in under way. It lives sealed in the person's own cookie, so
// visits to /auth/start take up nothing here and nobody can crowd others out.
type flow struct {
	State, Nonce, Verifier, Subject, Draft string
	Until                                  int64
}

// The key is made when the service starts: a restart only costs the sign-ins
// that were half way.
func flowSeal() cipher.AEAD {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	seal, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return seal
}
func (a *Auth) seal(f flow) string {
	nonce := make([]byte, a.flows.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(a.flows.Seal(nonce, nonce, canonical(f), []byte("ceratine-av-flow")))
}
func (a *Auth) open(sealed string) (flow, error) {
	var f flow
	b, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(b) < a.flows.NonceSize() {
		return f, ErrDenied
	}
	plain, err := a.flows.Open(nil, b[:a.flows.NonceSize()], b[a.flows.NonceSize():], []byte("ceratine-av-flow"))
	if err != nil || json.Unmarshal(plain, &f) != nil || time.Now().Unix() >= f.Until {
		return flow{}, ErrDenied
	}
	return f, nil
}
func (a *Auth) principal(r *http.Request) (Principal, error) {
	c, e := r.Cookie(a.cookieName("session"))
	if e != nil {
		return Principal{}, ErrDenied
	}
	return a.store.Principal(r.Context(), c.Value)
}
func (a *Auth) Logout(w http.ResponseWriter, r *http.Request, p Principal) {
	_, err := a.store.DB.Exec(r.Context(), "DELETE FROM sessions WHERE token_hash=$1", p.TokenHash)
	if err != nil {
		http.Error(w, "Sign-out unavailable", 503)
		return
	}
	a.cookie(w, "session", "", -1)
	dest := "/login?s=logout"
	if a.endSession != "" {
		u, _ := url.Parse(a.endSession)
		q := u.Query()
		q.Set("client_id", a.cfg.ClientID)
		q.Set("post_logout_redirect_uri", a.cfg.BaseURL+dest)
		u.RawQuery = q.Encode()
		dest = u.String()
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}
func (a *Auth) Backchannel(w http.ResponseWriter, r *http.Request) {
	fail := func() { http.Error(w, "Invalid logout token", 400) }
	r.Body = http.MaxBytesReader(w, r.Body, 32768)
	if r.ParseForm() != nil {
		fail()
		return
	}
	raw := r.PostForm.Get("logout_token")
	if raw == "" || len(raw) > 16384 {
		fail()
		return
	}
	parsed, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(parsed.Signatures) != 1 {
		fail()
		return
	}
	typ := parsed.Signatures[0].Header.ExtraHeaders["typ"]
	if typ != nil && typ != "logout+jwt" {
		fail()
		return
	}
	payload, err := a.keys.VerifySignature(r.Context(), raw)
	if err != nil {
		fail()
		return
	}
	var claims struct {
		jwt.Claims
		SID    string                     `json:"sid"`
		Events map[string]json.RawMessage `json:"events"`
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(payload, &claims) != nil || json.Unmarshal(payload, &fields) != nil || claims.ValidateWithLeeway(jwt.Expected{Issuer: a.cfg.Issuer, AnyAudience: jwt.Audience{a.cfg.ClientID}, Time: time.Now()}, time.Minute) != nil || claims.IssuedAt == nil || time.Since(claims.IssuedAt.Time()) > 5*time.Minute || claims.IssuedAt.Time().After(time.Now().Add(time.Minute)) || claims.ID == "" || len(claims.ID) > 255 || len(claims.SID) > 255 || len(claims.Subject) > 255 || (claims.SID == "" && claims.Subject == "") || fields["nonce"] != nil || string(claims.Events[logoutEvent]) != "{}" {
		fail()
		return
	}
	tx, err := a.store.DB.Begin(r.Context())
	if err != nil {
		http.Error(w, "Logout unavailable", 503)
		return
	}
	defer tx.Rollback(r.Context())
	if _, err = tx.Exec(r.Context(), `INSERT INTO logout_replays VALUES($1,now()+interval '10 minutes')`, claims.ID); err != nil {
		fail()
		return
	}
	if claims.SID != "" {
		_, err = tx.Exec(r.Context(), `DELETE FROM sessions WHERE sid=$1 AND ($2='' OR subject=$2)`, claims.SID, claims.Subject)
	} else {
		_, err = tx.Exec(r.Context(), `DELETE FROM sessions WHERE subject=$1`, claims.Subject)
	}
	if err != nil || audit(r.Context(), tx, "auth-center", "session.revoked", claims.Subject, claims.SID) != nil || tx.Commit(r.Context()) != nil {
		http.Error(w, "Logout unavailable", 503)
		return
	}
	w.WriteHeader(204)
}

// SyncAccess reports only the admins who are enabled. A transaction holds the
// advisory lock of the admin list across the bounded request so reports cannot race
// local revocation. It never grants access from the response's email alone.
func (a *Auth) SyncAccess(ctx context.Context, actor string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	tx, err := a.store.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(648251291)"); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT subject,email,name FROM admins WHERE enabled ORDER BY subject`)
	if err != nil {
		return err
	}
	people := []map[string]any{}
	expected := map[string]string{}
	for rows.Next() {
		var sub, email, name string
		if err = rows.Scan(&sub, &email, &name); err != nil {
			rows.Close()
			return err
		}
		expected[email] = sub
		people = append(people, a.person(sub, email, name, true))
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	answer, err := a.report(ctx, true, people)
	if err != nil {
		return err
	}
	if len(answer) != len(expected) {
		return errors.New("Auth Center access report refused")
	}
	for email, sub := range answer {
		if expected[email] == "" || expected[email] != sub {
			return errors.New("Auth Center knows one of the admins as somebody else")
		}
	}
	_, err = tx.Exec(ctx, `INSERT INTO settings VALUES('access_sync',$1) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, canonical(map[string]any{"state": "synced", "at": time.Now().UTC()}))
	if err != nil {
		return err
	}
	if err = audit(ctx, tx, actor, "access.synced", a.cfg.ClientID, ""); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// person is one admin as the Auth Center is told of them. Without a place they
// are taken off its list.
func (a *Auth) person(sub, email, name string, place bool) map[string]any {
	places := []any{}
	if place {
		places = append(places, map[string]string{"kind": "admin", "id": "central-av", "name": "Ceratine Threat Database", "url": a.cfg.BaseURL + "/"})
	}
	p := map[string]any{"email": email, "name": name, "places": places}
	if sub != "" {
		p["server_user_id"] = sub
	}
	return p
}

// report tells the Auth Center who may sign in here and returns its own id for
// each of them, by email address.
func (a *Auth) report(ctx context.Context, full bool, people []map[string]any) (map[string]string, error) {
	assertion, err := a.assertion(a.cfg.Issuer + "/api")
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "PUT", a.cfg.Issuer+"/api/v1/access", bytes.NewReader(canonical(map[string]any{"full": full, "people": people})))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+assertion)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, errors.New("the Auth Center did not answer; try again")
	}
	defer resp.Body.Close()
	var result struct {
		People []struct{ Email, Sub string } `json:"people"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&result) != nil {
		return nil, errors.New("the Auth Center refused the list of admins")
	}
	out := map[string]string{}
	for _, p := range result.People {
		out[p.Email] = p.Sub
	}
	return out, nil
}

// AddAdmin lets a person in by their email address. The Auth Center says who
// that is: nobody has to look up an id, and nobody can be let in under another
// person's.
func (a *Auth) AddAdmin(ctx context.Context, actor, email, name, role string) error {
	email, name = strings.ToLower(strings.TrimSpace(email)), strings.TrimSpace(name)
	if err := checkAdmin(Admin{Subject: "unknown", Email: email, Name: name, Role: role}); err != nil {
		return err
	}
	answer, err := a.report(ctx, false, []map[string]any{a.person("", email, name, true)})
	if err != nil {
		return err
	}
	if answer[email] == "" {
		return errors.New("the Auth Center does not know this address")
	}
	if err = a.store.SetAdmin(ctx, actor, Admin{Subject: answer[email], Email: email, Name: name, Role: role, Enabled: true}); err != nil {
		return err
	}
	// They are in. If the full list does not reach the Auth Center now, the page
	// says so and offers to send it again.
	_ = a.SyncAccess(ctx, actor)
	return nil
}

// ChangeAdmin changes what an admin may do, or whether they may come in at all.
// It ends their sessions here.
func (a *Auth) ChangeAdmin(ctx context.Context, actor, subject, role string, enabled bool) error {
	var v Admin
	if err := a.store.DB.QueryRow(ctx, `SELECT subject,email,name FROM admins WHERE subject=$1`, subject).Scan(&v.Subject, &v.Email, &v.Name); err != nil {
		return err
	}
	v.Role, v.Enabled = role, enabled
	if err := a.store.SetAdmin(ctx, actor, v); err != nil {
		return err
	}
	_ = a.SyncAccess(ctx, actor)
	return nil
}
func (s *Store) AccessStatus(ctx context.Context) string {
	var b []byte
	if s.DB.QueryRow(ctx, "SELECT value FROM settings WHERE key='access_sync'").Scan(&b) != nil {
		return "pending"
	}
	var v struct {
		State string    `json:"state"`
		At    time.Time `json:"at"`
	}
	if json.Unmarshal(b, &v) != nil {
		return "error"
	}
	if v.State == "synced" && time.Since(v.At) > 24*time.Hour {
		return "stale"
	}
	return v.State
}
