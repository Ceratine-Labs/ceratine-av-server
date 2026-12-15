package central

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Ceratine-Labs/ceratine-av-server/release"
	"github.com/jackc/pgx/v5"
)

// PublisherConfig identifies operator-provisioned trust. No browser request can
// select a registry, key, epoch or minimum supported engine version.
type PublisherConfig struct {
	RegistryID           string          `json:"registry_id"`
	KeyEpoch             uint64          `json:"key_epoch"`
	KeyPath              string          `json:"key_path"`
	MinimumEngineVersion release.Version `json:"minimum_engine_version"`
}
type Publisher struct {
	config PublisherConfig
	key    ed25519.PrivateKey
}

func GenerateFeedKey(path string) ([]byte, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	b, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	err = pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: b})
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return nil, err
	}
	return pub, closeErr
}
func LoadPublisher(cfg PublisherConfig) (*Publisher, error) {
	if !filepath.IsAbs(cfg.KeyPath) {
		return nil, errors.New("absolute native signing key path required")
	}
	b, err := privateFile(cfg.KeyPath, 16384)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("native publisher requires a private Ed25519 PKCS8 key")
	}
	value, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid native signing key")
	}
	key, ok := value.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("native publisher requires Ed25519")
	}
	p := &Publisher{cfg, key}
	if err = p.Trust(1).Validate(); err != nil {
		return nil, err
	}
	return p, nil
}
func (p *Publisher) Trust(floor uint64) release.Trust {
	return release.Trust{RegistryID: p.config.RegistryID, StreamID: release.NativeStream, MinimumRelease: floor, MinimumEpoch: p.config.KeyEpoch, Keys: []release.PinnedKey{{Epoch: p.config.KeyEpoch, PublicKey: p.key.Public().(ed25519.PublicKey)}}}
}

// InitPublisher is an explicit operator command. It never replaces existing
// identity or rotates keys implicitly. Key rotation needs a separate ceremony.
func (s *Store) InitPublisher(ctx context.Context, p *Publisher) error {
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(648251292)"); e != nil {
		return e
	}
	var count int
	if e = tx.QueryRow(ctx, "SELECT count(*) FROM native_registry").Scan(&count); e != nil {
		return e
	}
	if count != 0 {
		return errors.New("publisher already initialized; refusing identity or key replacement")
	}
	pub := p.key.Public().(ed25519.PublicKey)
	if _, e = tx.Exec(ctx, `INSERT INTO native_registry(singleton,registry_id,key_epoch,key_id,public_key) VALUES(true,$1,$2,$3,$4)`, p.config.RegistryID, p.config.KeyEpoch, release.KeyID(pub), []byte(pub)); e != nil {
		return e
	}
	if e = audit(ctx, tx, "operator", "publisher.initialized", p.config.RegistryID, release.KeyID(pub)); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (s *Store) CheckPublisher(ctx context.Context, p *Publisher) error {
	var registry, keyID string
	var epoch uint64
	if e := s.DB.QueryRow(ctx, `SELECT registry_id,key_epoch,key_id FROM native_registry WHERE singleton`).Scan(&registry, &epoch, &keyID); e != nil {
		return errors.New("native publisher requires operator initialization")
	}
	if registry != p.config.RegistryID || epoch != p.config.KeyEpoch || keyID != release.KeyID(p.key.Public().(ed25519.PublicKey)) {
		return errors.New("native publisher differs from persisted registry identity")
	}
	return nil
}
func (s *Store) Publish(ctx context.Context, p Principal, hash, build, note string, publisher *Publisher) (int64, error) {
	if publisher == nil {
		return 0, errors.New("native publisher unavailable")
	}
	return s.promote(ctx, p, hash, build, note, publisher)
}
func (p *Publisher) sign(ctx context.Context, tx pgx.Tx, sequence int64) error {
	if sequence < 1 || uint64(sequence) > release.MaxSequence {
		return errors.New("native sequence exhausted")
	}
	var registry, keyID string
	var epoch uint64
	if e := tx.QueryRow(ctx, `SELECT registry_id,key_epoch,key_id FROM native_registry WHERE singleton FOR SHARE`).Scan(&registry, &epoch, &keyID); e != nil {
		return e
	}
	if registry != p.config.RegistryID || epoch != p.config.KeyEpoch || keyID != release.KeyID(p.key.Public().(ed25519.PublicKey)) {
		return errors.New("publisher identity changed")
	}
	var rules []byte
	var issued, expires time.Time
	if e := tx.QueryRow(ctx, `SELECT a.rules,r.created_at,r.expires_at FROM releases r JOIN artifacts a ON a.hash=r.artifact_hash WHERE r.sequence=$1`, sequence).Scan(&rules, &issued, &expires); e != nil {
		return e
	}
	m := release.Manifest{Format: release.ManifestFormat, RegistryID: registry, StreamID: release.NativeStream, Release: uint64(sequence), KeyEpoch: epoch, KeyID: keyID, IssuedAt: issued.UTC().Truncate(time.Second).Format(time.RFC3339), ExpiresAt: expires.UTC().Truncate(time.Second).Format(time.RFC3339), Artifact: release.Descriptor{Format: "ceratine-rules-v1", Semantics: "ceratine-native/1", EngineID: "ceratine-native", EngineABI: 1, MinimumEngineVersion: p.config.MinimumEngineVersion, ByteLength: len(rules), SHA256: release.Digest(rules)}}
	manifest, e := json.Marshal(m)
	if e != nil {
		return e
	}
	envelope, e := release.SignManifest(manifest, rules, p.key)
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `INSERT INTO native_publications(sequence,registry_id,key_epoch,key_id,manifest_sha256,envelope) VALUES($1,$2,$3,$4,$5,$6)`, sequence, registry, epoch, keyID, release.Digest(manifest), envelope)
	return e
}

// AddFeedClient returns a one-time secret. Callers must save it privately and
// must not log it or put it in a URL. This never grants staff/browser access.
func (s *Store) AddFeedClient(ctx context.Context, name string, expires time.Time) (string, string, error) {
	if len(strings.TrimSpace(name)) < 1 || len(name) > 120 || !expires.After(time.Now()) || expires.After(time.Now().Add(366*24*time.Hour)) {
		return "", "", errors.New("feed client requires a name and expiry within 366 days")
	}
	id := randomToken()
	token := "avf_" + randomToken()
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return "", "", e
	}
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, `INSERT INTO native_feed_clients(id,name,token_hash,expires_at) VALUES($1,$2,$3,$4)`, id, name, digest([]byte(token)), expires); e != nil {
		return "", "", e
	}
	if e = audit(ctx, tx, "operator", "feed-client.created", id, name); e != nil {
		return "", "", e
	}
	e = tx.Commit(ctx)
	return id, token, e
}
func (s *Store) RevokeFeedClient(ctx context.Context, id string) error {
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	tag, e := tx.Exec(ctx, `UPDATE native_feed_clients SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, id)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	if e = audit(ctx, tx, "operator", "feed-client.revoked", id, ""); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (s *Server) nativeFeed(w http.ResponseWriter, r *http.Request) {
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 || !strings.HasPrefix(headers[0], "Bearer avf_") || len(headers[0]) > 128 {
		http.Error(w, "Feed authentication required", 401)
		return
	}
	token := strings.TrimPrefix(headers[0], "Bearer ")
	var id string
	if e := s.Store.DB.QueryRow(r.Context(), `SELECT id FROM native_feed_clients WHERE token_hash=$1 AND revoked_at IS NULL AND expires_at>now()`, digest([]byte(token))).Scan(&id); e != nil {
		http.Error(w, "Feed authentication required", 401)
		return
	}
	// Inspect the newest publication first. Never serve an older release when the
	// newest is revoked/expired: previously enrolled clients must retain floors.
	var envelope []byte
	var expires time.Time
	var revoked *time.Time
	var sequence int64
	e := s.Store.DB.QueryRow(r.Context(), `SELECT n.envelope,r.expires_at,r.revoked_at,r.sequence FROM native_publications n JOIN releases r USING(sequence) ORDER BY n.sequence DESC LIMIT 1`).Scan(&envelope, &expires, &revoked, &sequence)
	if errors.Is(e, pgx.ErrNoRows) {
		http.Error(w, "No native publication", 404)
		return
	}
	if e != nil {
		http.Error(w, "Feed unavailable", 503)
		return
	}
	if revoked != nil || !time.Now().Before(expires.UTC().Truncate(time.Second)) {
		http.Error(w, "Latest native publication unavailable", 410)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", fmt.Sprintf(`"%s"`, digest(envelope)))
	w.Write(envelope)
}
