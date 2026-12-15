package central

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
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
	if err = p.trust(release.ThreatStream, 1).Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// InitPublisher is an explicit operator command. It never replaces an identity;
// keys change hands through PinNext and Rotate.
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
func (s *Store) PublishNative(ctx context.Context, p Principal, hash, build, note string, publisher *Publisher) (int64, error) {
	if publisher == nil {
		return 0, errors.New("native publisher unavailable")
	}
	return s.promote(ctx, p, hash, build, note, publisher)
}
func (p *Publisher) sign(ctx context.Context, tx pgx.Tx, sequence int64) error {
	if sequence < 1 || uint64(sequence) > release.MaxSequence {
		return errors.New("native sequence exhausted")
	}
	now, e := p.identity(ctx, tx)
	if e != nil {
		return e
	}
	registry, epoch, keyID := now.Registry, now.Epoch, now.KeyID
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
