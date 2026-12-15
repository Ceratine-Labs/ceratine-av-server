package release

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) ([]byte, Trust, time.Time, Manifest) {
	t.Helper()
	raw, e := os.ReadFile("testdata/signed-envelope.json")
	if e != nil {
		t.Fatal(e)
	}
	var envelope Envelope
	if e = json.Unmarshal(raw, &envelope); e != nil {
		t.Fatal(e)
	}
	manifest, _ := base64.StdEncoding.DecodeString(envelope.ManifestBase64)
	m, e := parseManifest(manifest)
	if e != nil {
		t.Fatal(e)
	}
	key, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	trust := Trust{m.RegistryID, NativeStream, 1, 1, []PinnedKey{{1, key, false}}}
	now, _ := time.Parse(time.RFC3339, "2026-12-15T00:00:00Z")
	return raw, trust, now, m
}
func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func signed(t *testing.T, m Manifest, artifact []byte, key ed25519.PrivateKey) []byte {
	t.Helper()
	m.KeyID = KeyID(key.Public().(ed25519.PublicKey))
	m.Artifact.ByteLength = len(artifact)
	m.Artifact.SHA256 = Digest(artifact)
	b, e := SignManifest(mustJSON(t, m), artifact, key)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestReviewedSigningVector(t *testing.T) {
	raw, trust, now, _ := fixture(t)
	c, e := Verify(raw, trust, nil, now, time.Time{}, true, Version{1, 0, 0})
	if e != nil {
		t.Fatal(e)
	}
	var vector struct {
		ManifestSHA256 string `json:"manifest_sha256"`
		SignedSHA256   string `json:"signed_message_sha256"`
	}
	b, _ := os.ReadFile("testdata/signing-vector.json")
	if e = json.Unmarshal(b, &vector); e != nil {
		t.Fatal(e)
	}
	if c.digest != vector.ManifestSHA256 || Digest(framing(c.manifestBytes)) != vector.SignedSHA256 {
		t.Fatal("reviewed framing differs")
	}
	if !bytes.Equal(c.Envelope(), raw) {
		t.Fatal("original envelope changed")
	}
	copied := c.Artifact()
	copied[0] ^= 1
	if bytes.Equal(copied, c.Artifact()) {
		t.Fatal("candidate alias")
	}
	high := c.HighWater()
	if _, e = Verify(raw, trust, &high, now, now, true, Version{1, 0, 0}); e != nil {
		t.Fatal("identical accepted release rejected", e)
	}
}
func TestEnvelopeAndManifestRejections(t *testing.T) {
	_, trust, now, m := fixture(t)
	_, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	trust.Keys[0].PublicKey = private.Public().(ed25519.PublicKey)
	m.Artifact.MinimumEngineVersion = Version{1, 0, 0}
	artifact := []byte(`{"original":"benign test"}`)
	valid := signed(t, m, artifact, private)
	var envelope Envelope
	_ = json.Unmarshal(valid, &envelope)
	cases := map[string][]byte{
		"outer duplicate":  append([]byte(`{"format":"ceratine-av-envelope-v2",`), valid[1:]...),
		"outer unknown":    append([]byte(`{"extra":1,`), valid[1:]...),
		"outer wrong case": bytes.Replace(valid, []byte(`"format"`), []byte(`"Format"`), 1),
		"trailing":         append(bytes.Clone(valid), []byte(`{}`)...),
		"invalid UTF8":     append(bytes.Clone(valid), 0xff),
		"too large":        bytes.Repeat([]byte(" "), streams[NativeStream].MaxEnvelope+1),
	}
	for name, change := range map[string]func(*Envelope){
		"signature tamper": func(v *Envelope) {
			sig, _ := base64.StdEncoding.DecodeString(v.Signature)
			sig[0] ^= 1
			v.Signature = base64.StdEncoding.EncodeToString(sig)
		},
		"artifact tamper":     func(v *Envelope) { v.ArtifactBase64 = base64.StdEncoding.EncodeToString([]byte("other")) },
		"artifact whitespace": func(v *Envelope) { v.ArtifactBase64 += "\n" },
		"manifest whitespace": func(v *Envelope) { v.ManifestBase64 += "\n" },
		"unpadded":            func(v *Envelope) { v.Signature = strings.TrimRight(v.Signature, "=") },
		"short signature":     func(v *Envelope) { v.Signature = "AA==" },
	} {
		v := envelope
		change(&v)
		cases[name] = mustJSON(t, v)
	}
	manifest, _ := base64.StdEncoding.DecodeString(envelope.ManifestBase64)
	variants := map[string][]byte{
		"manifest duplicate": append([]byte(`{"release":1,`), manifest[1:]...),
		"null version":       bytes.Replace(manifest, []byte(`"minimum_engine_version":[1,0,0]`), []byte(`"minimum_engine_version":[null,0,0]`), 1),
		"short version":      bytes.Replace(manifest, []byte(`"minimum_engine_version":[1,0,0]`), []byte(`"minimum_engine_version":[1,0]`), 1),
		"float":              bytes.Replace(manifest, []byte(`"key_epoch":1`), []byte(`"key_epoch":1.0`), 1),
		"exponent":           bytes.Replace(manifest, []byte(`"key_epoch":1`), []byte(`"key_epoch":1e0`), 1),
		"negative zero":      bytes.Replace(manifest, []byte(`"engine_abi":1`), []byte(`"engine_abi":-0`), 1),
		"surrogate":          bytes.Replace(manifest, []byte(`"native-v1"`), []byte(`"\ud800"`), 1),
		"registry newline":   bytes.Replace(manifest, []byte(m.RegistryID), []byte(m.RegistryID+`\n`), 1),
		"invalid calendar":   bytes.Replace(manifest, []byte(`2026-12-14`), []byte(`2026-02-30`), 1),
	}
	for name, b := range variants {
		if bytes.Equal(b, manifest) {
			t.Fatalf("ineffective fixture mutation %s", name)
		}
		v := envelope
		v.ManifestBase64 = base64.StdEncoding.EncodeToString(b)
		v.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(private, framing(b)))
		cases[name] = mustJSON(t, v)
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			if _, e := Verify(b, trust, nil, now, time.Time{}, true, Version{1, 0, 0}); !errors.Is(e, ErrUntrusted) {
				t.Fatalf("got %v", e)
			}
		})
	}
}
func TestRotationRollbackExpiryAndCapabilities(t *testing.T) {
	_, trust, now, m := fixture(t)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	pub2, key2, _ := ed25519.GenerateKey(rand.Reader)
	trust.Keys = []PinnedKey{{1, pub, false}, {2, pub2, false}}
	artifact := []byte(`{"test":"original"}`)
	m.Release = 10
	b := signed(t, m, artifact, key)
	c, e := Verify(b, trust, nil, now, time.Time{}, true, Version{1, 0, 0})
	if e != nil {
		t.Fatal(e)
	}
	high := c.HighWater()
	for _, tc := range []struct {
		name   string
		change func(*Manifest)
		key    ed25519.PrivateKey
		want   error
	}{
		{"lower release", func(m *Manifest) { m.Release = 9 }, key, ErrRollback},
		{"higher epoch lower release", func(m *Manifest) { m.KeyEpoch = 2; m.Release = 9 }, key2, ErrRollback},
		{"equal release different manifest", func(m *Manifest) { m.ExpiresAt = "2026-12-22T00:00:00Z" }, key, ErrRollback},
		{"unsigned epoch mismatch", func(m *Manifest) { m.KeyEpoch = 2; m.Release = 11 }, key, ErrUntrusted},
		{"different registry", func(m *Manifest) { m.RegistryID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" }, key, ErrUntrusted},
		{"expired", func(m *Manifest) {
			m.IssuedAt = "2026-12-14T00:00:00Z"
			m.ExpiresAt = "2026-12-15T00:00:00Z"
			m.Release = 11
		}, key, ErrExpired},
		{"future", func(m *Manifest) { m.IssuedAt = "2026-12-15T00:01:01Z"; m.Release = 11 }, key, ErrUntrusted},
		{"engine version", func(m *Manifest) { m.Artifact.MinimumEngineVersion = Version{1, 1, 0}; m.Release = 11 }, key, ErrUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := m
			tc.change(&v)
			b := signed(t, v, artifact, tc.key)
			_, e := Verify(b, trust, &high, now, time.Time{}, true, Version{1, 0, 0})
			if !errors.Is(e, tc.want) {
				t.Fatalf("got %v want %v", e, tc.want)
			}
		})
	}
	newer := m
	newer.Release = 11
	newer.KeyEpoch = 2
	c, e = Verify(signed(t, newer, artifact, key2), trust, &high, now, time.Time{}, true, Version{1, 0, 0})
	if e != nil {
		t.Fatal(e)
	}
	rotated := c.HighWater()
	oldEpoch := m
	oldEpoch.Release = 12
	if _, e = Verify(signed(t, oldEpoch, artifact, key), trust, &rotated, now, time.Time{}, true, Version{1, 0, 0}); !errors.Is(e, ErrRollback) {
		t.Fatal("epoch rollback", e)
	}
	if _, e = Verify(b, trust, nil, now, now.Add(time.Second), true, Version{1, 0, 0}); !errors.Is(e, ErrClock) {
		t.Fatal(e)
	}
	if _, e = Verify(b, trust, nil, now, time.Time{}, false, Version{1, 0, 0}); !errors.Is(e, ErrClock) {
		t.Fatal(e)
	}
	trust.MinimumRelease = 11
	if _, e = Verify(b, trust, nil, now, time.Time{}, true, Version{1, 0, 0}); !errors.Is(e, ErrRollback) {
		t.Fatal("first enrollment floor", e)
	}
	trust.MinimumRelease = 1
	trust.Keys[0].Revoked = true
	if _, e = Verify(b, trust, nil, now, time.Time{}, true, Version{1, 0, 0}); !errors.Is(e, ErrRevoked) {
		t.Fatal(e)
	}
}
func TestSignerAndLifetimeBounds(t *testing.T) {
	_, _, _, m := fixture(t)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	a := []byte("original fixture")
	m.KeyID = KeyID(key.Public().(ed25519.PublicKey))
	m.Artifact.ByteLength = len(a)
	m.Artifact.SHA256 = Digest(a)
	if _, e := SignManifest(mustJSON(t, m), a, nil); e == nil {
		t.Fatal("nil key")
	}
	corrupt := bytes.Clone(key)
	corrupt[63] ^= 1
	if _, e := SignManifest(mustJSON(t, m), a, corrupt); e == nil {
		t.Fatal("mismatched private key")
	}
	for _, expiry := range []string{"2026-12-14T00:00:00Z", "2027-01-15T00:00:00Z", "2026-13-01T00:00:00Z", "2026-12-20T00:00:00+00:00", "2026-12-20T00:00:00.000Z"} {
		v := m
		v.ExpiresAt = expiry
		if _, e := SignManifest(mustJSON(t, v), a, key); e == nil {
			t.Fatalf("accepted expiry %s", expiry)
		}
	}
}
func TestThreatStreamRenewsTheSameRelease(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	trust := Trust{"00000000-0000-4000-8000-000000000001", ThreatStream, 1, 1, []PinnedKey{{1, pub, false}}}
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	z.Write([]byte(`{"format":"ceratine-threats-v1"}`))
	z.Close()
	artifact := packed.Bytes()
	day := time.Date(2026, 12, 15, 4, 0, 0, 0, time.UTC)
	at := func(issued time.Time) Manifest {
		s := streams[ThreatStream]
		return Manifest{Format: ManifestFormat, RegistryID: trust.RegistryID, StreamID: ThreatStream, Release: 12, KeyEpoch: 1, IssuedAt: issued.Format(time.RFC3339), ExpiresAt: issued.Add(30 * 24 * time.Hour).Format(time.RFC3339), Artifact: Descriptor{Format: s.Format, Semantics: s.Semantics, EngineID: s.EngineID, EngineABI: s.EngineABI}}
	}
	verify := func(raw []byte, high *HighWater, now time.Time) (*Candidate, error) {
		return Verify(raw, trust, high, now, time.Time{}, true, Version{})
	}
	first, e := verify(signed(t, at(day), artifact, key), nil, day)
	if e != nil {
		t.Fatal(e)
	}
	high := first.HighWater()
	next := day.Add(24 * time.Hour)
	again, e := verify(signed(t, at(next), artifact, key), &high, next)
	if e != nil {
		t.Fatal("the same release signed again was refused", e)
	}
	high = again.HighWater()
	if _, e = verify(signed(t, at(day), artifact, key), &high, next); !errors.Is(e, ErrRollback) {
		t.Fatal("an older signature came back", e)
	}
	if _, e = verify(signed(t, at(next), append([]byte{}, append(artifact, 0)...), key), &high, next); !errors.Is(e, ErrRollback) {
		t.Fatal("other content under the same number", e)
	}
	old := high
	old.ArtifactSHA256 = ""
	if _, e = verify(signed(t, at(next.Add(time.Hour)), artifact, key), &old, next.Add(time.Hour)); !errors.Is(e, ErrRollback) {
		t.Fatal("renewed against a state that cannot prove the content", e)
	}
	// The native stream never renews, and one stream's key does not open another.
	other := trust
	other.StreamID = NativeStream
	if _, e = Verify(signed(t, at(day), artifact, key), other, nil, day, time.Time{}, true, Version{}); !errors.Is(e, ErrUntrusted) {
		t.Fatal("stream confusion", e)
	}
	wrong := at(day)
	wrong.Artifact.Format = "ceratine-rules-v1"
	wrong.KeyID, wrong.Artifact.ByteLength, wrong.Artifact.SHA256 = KeyID(pub), len(artifact), Digest(artifact)
	if _, e = SignManifest(mustJSON(t, wrong), artifact, key); !errors.Is(e, ErrUnsupported) {
		t.Fatal("rules in the threat stream", e)
	}
	b, e := Unpack(first.Artifact(), MaxThreatList)
	if e != nil || string(b) != `{"format":"ceratine-threats-v1"}` {
		t.Fatal("unpack", e)
	}
	if _, e = Unpack(artifact, 8); e == nil {
		t.Fatal("unpacked past the limit")
	}
	if _, e = Unpack(append(bytes.Clone(artifact), artifact...), MaxThreatList); e == nil {
		t.Fatal("a second member was ignored")
	}
}
func FuzzEnvelope(f *testing.F) {
	raw, _ := os.ReadFile("testdata/signed-envelope.json")
	f.Add(raw)
	f.Add([]byte(`{"format":null}`))
	key, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	trust := Trust{"00000000-0000-0000-0000-000000000001", NativeStream, 1, 1, []PinnedKey{{1, key, false}}}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > streams[NativeStream].MaxEnvelope+1 {
			return
		}
		_, _ = Verify(b, trust, nil, time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC), time.Time{}, true, Version{1, 0, 0})
	})
}
