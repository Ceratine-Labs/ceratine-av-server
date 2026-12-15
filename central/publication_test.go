package central

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/Ceratine-Labs/ceratine-av-server/release"
)

func testPublisher(t *testing.T, s *Store) *Publisher {
	t.Helper()
	path := filepath.Join(t.TempDir(), "feed.pem")
	if _, e := GenerateFeedKey(path); e != nil {
		t.Fatal(e)
	}
	p, e := LoadPublisher(PublisherConfig{"00000000-0000-4000-8000-000000000002", 1, path, release.Version{0, 1, 0}})
	if e != nil {
		t.Fatal(e)
	}
	if e = s.InitPublisher(context.Background(), p); e != nil {
		t.Fatal(e)
	}
	if e = s.CheckPublisher(context.Background(), p); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestNativePublicationAndFeed(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	v := realValidator(t)
	p := grant(t, s, "publisher-admin", "admin")
	publisher := testPublisher(t, s)
	rules, fixtures := fixtureData(t)
	hash, e := s.Stage(ctx, v, p.Subject, "Native original benign fixture", rules, fixtures)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.PublishNative(ctx, p, hash, v.BuildID(), "Before source approval", publisher); e == nil {
		t.Fatal("unreviewed publication")
	}
	approve(t, s, hash)
	stale := p
	stale.AuthTime = time.Now().Add(-10 * time.Minute)
	if _, e = s.PublishNative(ctx, stale, hash, v.BuildID(), "Without fresh MFA", publisher); e == nil {
		t.Fatal("stale publication")
	}
	bad := *publisher
	bad.config.KeyEpoch = 2
	if _, e = s.PublishNative(ctx, p, hash, v.BuildID(), "Mismatched identity", &bad); e == nil {
		t.Fatal("identity replacement")
	}
	var count int
	_ = s.DB.QueryRow(ctx, "SELECT count(*) FROM releases").Scan(&count)
	if count != 0 {
		t.Fatal("partial approval persisted")
	}
	seq, e := s.PublishNative(ctx, p, hash, v.BuildID(), "Reviewed original fixture", publisher)
	if e != nil {
		t.Fatal(e)
	}
	var envelope []byte
	if e = s.DB.QueryRow(ctx, "SELECT envelope FROM native_publications WHERE sequence=$1", seq).Scan(&envelope); e != nil {
		t.Fatal(e)
	}
	candidate, e := release.Verify(envelope, publisher.trust(release.NativeStream, uint64(seq)), nil, time.Now(), time.Time{}, true, release.Version{0, 1, 0})
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(candidate.Artifact(), rules) || candidate.Manifest().Release != uint64(seq) {
		t.Fatal("signed artifact identity changed")
	}
	releases, e := s.Releases(ctx)
	if e != nil || len(releases) != 1 || !releases[0].Signed {
		t.Fatalf("signed UI state: %+v %v", releases, e)
	}
	newer, e := s.PublishNative(ctx, p, hash, v.BuildID(), "Renewed deliberate review", publisher)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Revoke(ctx, p, newer, "Withdraw newest publication"); e != nil {
		t.Fatal(e)
	}
	if e = s.InitPublisher(ctx, publisher); e == nil {
		t.Fatal("reinitialized registry")
	}
	// A withdrawal revokes every dependent approval, including signed ones.
	a, e := s.Artifact(ctx, hash)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Review(ctx, p.Subject, a.Items[0].Fingerprint, "rejected", "Permission withdrawn"); e != nil {
		t.Fatal(e)
	}
	var revoked bool
	if e = s.DB.QueryRow(ctx, "SELECT revoked_at IS NOT NULL FROM releases WHERE sequence=$1", seq).Scan(&revoked); e != nil || !revoked {
		t.Fatal("source withdrawal", e)
	}
}
func TestNativeSignerConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "feed.pem")
	pub, e := GenerateFeedKey(path)
	if e != nil {
		t.Fatal(e)
	}
	if len(pub) != 32 {
		t.Fatal("public key size")
	}
	if _, e = GenerateFeedKey(path); e == nil {
		t.Fatal("overwrote key")
	}
	cfg := PublisherConfig{"00000000-0000-4000-8000-000000000002", 1, path, release.Version{0, 1, 0}}
	p, e := LoadPublisher(cfg)
	if e != nil {
		t.Fatal(e)
	}
	b, e := json.Marshal(p.trust(release.ThreatStream, 7))
	if e != nil || bytes.Contains(b, []byte("PRIVATE")) {
		t.Fatal("public trust export")
	}
	cfg.RegistryID = "bad"
	if _, e = LoadPublisher(cfg); e == nil {
		t.Fatal("bad registry")
	}
	cfg.RegistryID = "00000000-0000-4000-8000-000000000002"
	cfg.KeyEpoch = 0
	if _, e = LoadPublisher(cfg); e == nil {
		t.Fatal("zero epoch")
	}
	_, e = GenerateKey(filepath.Join(t.TempDir(), "auth.pem"))
	if e != nil {
		t.Fatal(e)
	}
}
