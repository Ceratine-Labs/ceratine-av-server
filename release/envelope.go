// Package release signs and authenticates what av.ceratine.com publishes: one
// envelope format, one stream for each kind of content. Verification never
// fetches keys, enrolls trust, interprets the artifact or changes what is active.
//
// The package uses the standard library only, so the client can carry a copy:
// scripts/copy-release.sh copies it and, with --check, proves the copy current.
package release

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
)

const (
	EnvelopeFormat        = "ceratine-av-envelope-v2"
	ManifestFormat        = "ceratine-release-v1"
	MaxManifest           = 65536
	MaxSequence    uint64 = 9007199254740991

	// NativeStream carries our own file rules, ThreatStream the threat list.
	NativeStream = "native-v1"
	ThreatStream = "threats-v1"
	// MaxThreatList is the largest threat list, unpacked.
	MaxThreatList = 16 << 20
)

// Stream fixes what one stream may carry. A manifest that names another format
// in that stream is refused, so an artifact can never be read as something else.
type Stream struct {
	Format, Semantics, EngineID string
	EngineABI                   uint64
	MaxArtifact, MaxEnvelope    int
	// Renews: the same release may be signed again, with the same artifact and a
	// later issue time. Every other change needs a higher release number.
	Renews bool
}

var streams = map[string]Stream{
	NativeStream: {"ceratine-rules-v1", "ceratine-native/1", "ceratine-native", 1, 1 << 20, 1500000, false},
	ThreatStream: {"ceratine-threats-v1", "ceratine-threats/1", "ceratine-threats", 1, 10 << 20, 14 << 20, true},
}

// StreamOf returns the limits and the content a stream carries.
func StreamOf(id string) (Stream, bool) { s, ok := streams[id]; return s, ok }

var (
	ErrUntrusted   = errors.New("untrusted release")
	ErrUnsupported = errors.New("unsupported release")
	ErrExpired     = errors.New("release expired")
	ErrClock       = errors.New("release clock untrusted")
	ErrRollback    = errors.New("release rollback or equivocation")
	ErrRevoked     = errors.New("release key locally revoked")
	ErrRecovery    = errors.New("release trust state requires explicit recovery")
)
var uuidPattern = regexp.MustCompile(`\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z`)
var hashPattern = regexp.MustCompile(`\A[0-9a-f]{64}\z`)
var timePattern = regexp.MustCompile(`\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\z`)

type Version [3]uint16

func (v Version) AtLeast(other Version) bool {
	for i := 0; i < 3; i++ {
		if v[i] != other[i] {
			return v[i] > other[i]
		}
	}
	return true
}

type Descriptor struct {
	Format               string  `json:"format"`
	Semantics            string  `json:"semantics"`
	EngineID             string  `json:"engine_id"`
	EngineABI            uint64  `json:"engine_abi"`
	MinimumEngineVersion Version `json:"minimum_engine_version"`
	ByteLength           int     `json:"byte_length"`
	SHA256               string  `json:"sha256"`
}
type Manifest struct {
	Format     string     `json:"format"`
	RegistryID string     `json:"registry_id"`
	StreamID   string     `json:"stream_id"`
	Release    uint64     `json:"release"`
	KeyEpoch   uint64     `json:"key_epoch"`
	KeyID      string     `json:"key_id"`
	IssuedAt   string     `json:"issued_at"`
	ExpiresAt  string     `json:"expires_at"`
	Artifact   Descriptor `json:"artifact"`
}
type Envelope struct {
	Format         string `json:"format"`
	ManifestBase64 string `json:"manifest_base64"`
	Signature      string `json:"signature"`
	ArtifactBase64 string `json:"artifact_base64"`
}

// PinnedKey is installed through a local administrator enrollment operation.
// It is never accepted from the release being verified.
type PinnedKey struct {
	Epoch     uint64 `json:"epoch"`
	PublicKey []byte `json:"public_key"`
	Revoked   bool   `json:"revoked"`
}
type Trust struct {
	RegistryID     string      `json:"registry_id"`
	StreamID       string      `json:"stream_id"`
	MinimumRelease uint64      `json:"minimum_release"`
	MinimumEpoch   uint64      `json:"minimum_epoch"`
	Keys           []PinnedKey `json:"keys"`
}
type HighWater struct {
	Release        uint64 `json:"release"`
	Epoch          uint64 `json:"epoch"`
	ManifestSHA256 string `json:"manifest_sha256"`
	// ArtifactSHA256 and IssuedAt let a renewing stream accept the same release
	// signed again. Without them only the identical manifest is accepted.
	ArtifactSHA256 string `json:"artifact_sha256,omitempty"`
	IssuedAt       string `json:"issued_at,omitempty"`
}

// Candidate holds authenticated bytes, but does not mean compiled or activated.
// Artifact/Envelope return copies so callers cannot mutate a verified candidate.
type Candidate struct {
	manifest                          Manifest
	manifestBytes, artifact, envelope []byte
	digest                            string
}

func (c *Candidate) Manifest() Manifest { return c.manifest }
func (c *Candidate) Artifact() []byte   { return bytes.Clone(c.artifact) }
func (c *Candidate) Envelope() []byte   { return bytes.Clone(c.envelope) }
func (c *Candidate) HighWater() HighWater {
	return HighWater{c.manifest.Release, c.manifest.KeyEpoch, c.digest, c.manifest.Artifact.SHA256, c.manifest.IssuedAt}
}
func Digest(b []byte) string             { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
func KeyID(key ed25519.PublicKey) string { return Digest(key) }
func framing(manifest []byte) []byte {
	b := make([]byte, 0, len(EnvelopeFormat)+5+len(manifest))
	b = append(b, []byte(EnvelopeFormat)...)
	b = append(b, 0)
	b = binary.BigEndian.AppendUint32(b, uint32(len(manifest)))
	return append(b, manifest...)
}
func fields(m map[string]any, names ...string) bool {
	if len(m) != len(names) {
		return false
	}
	for _, n := range names {
		if _, ok := m[n]; !ok {
			return false
		}
	}
	return true
}
func decode64(s string, max int) ([]byte, error) {
	if len(s) == 0 || len(s) > base64.StdEncoding.EncodedLen(max) || strings.ContainsAny(s, "\r\n") {
		return nil, ErrUntrusted
	}
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	if e != nil || len(b) == 0 || len(b) > max || base64.StdEncoding.EncodeToString(b) != s {
		return nil, ErrUntrusted
	}
	return b, nil
}
func timestamp(s string) (time.Time, error) {
	if !timePattern.MatchString(s) {
		return time.Time{}, ErrUntrusted
	}
	t, e := time.Parse(time.RFC3339, s)
	if e != nil || t.Format(time.RFC3339) != s {
		return time.Time{}, ErrUntrusted
	}
	return t, nil
}
func parseManifest(raw []byte) (Manifest, error) {
	var m Manifest
	root, e := StrictObject(raw, MaxManifest)
	if e != nil || !fields(root, "format", "registry_id", "stream_id", "release", "key_epoch", "key_id", "issued_at", "expires_at", "artifact") {
		return m, ErrUntrusted
	}
	a, ok := root["artifact"].(map[string]any)
	if !ok || !fields(a, "format", "semantics", "engine_id", "engine_abi", "minimum_engine_version", "byte_length", "sha256") {
		return m, ErrUntrusted
	}
	version, ok := a["minimum_engine_version"].([]any)
	if !ok || len(version) != 3 {
		return m, ErrUntrusted
	}
	for _, value := range version {
		n, ok := value.(int64)
		if !ok || n < 0 || n > 65535 {
			return m, ErrUntrusted
		}
	}
	if json.Unmarshal(raw, &m) != nil {
		return m, ErrUntrusted
	}
	stream, known := streams[m.StreamID]
	if m.Format != ManifestFormat || !uuidPattern.MatchString(m.RegistryID) || !known || m.Release < 1 || m.Release > MaxSequence || m.KeyEpoch < 1 || m.KeyEpoch > MaxSequence || !hashPattern.MatchString(m.KeyID) || !hashPattern.MatchString(m.Artifact.SHA256) || m.Artifact.ByteLength < 1 || m.Artifact.ByteLength > stream.MaxArtifact {
		return m, ErrUntrusted
	}
	issued, e := timestamp(m.IssuedAt)
	if e != nil {
		return m, e
	}
	expires, e := timestamp(m.ExpiresAt)
	if e != nil || !issued.Before(expires) || expires.Sub(issued) > 30*24*time.Hour {
		return m, ErrUntrusted
	}
	if m.Artifact.Format != stream.Format || m.Artifact.Semantics != stream.Semantics || m.Artifact.EngineID != stream.EngineID || m.Artifact.EngineABI != stream.EngineABI {
		return m, ErrUnsupported
	}
	return m, nil
}
func (t Trust) Validate() error {
	if _, known := streams[t.StreamID]; !uuidPattern.MatchString(t.RegistryID) || !known || t.MinimumRelease < 1 || t.MinimumRelease > MaxSequence || t.MinimumEpoch < 1 || t.MinimumEpoch > MaxSequence || len(t.Keys) < 1 || len(t.Keys) > 2 {
		return ErrRecovery
	}
	seen := map[string]bool{}
	epochs := map[uint64]bool{}
	for _, k := range t.Keys {
		id := Digest(k.PublicKey)
		if len(k.PublicKey) != ed25519.PublicKeySize || k.Epoch < t.MinimumEpoch || k.Epoch > MaxSequence || seen[id] || epochs[k.Epoch] {
			return ErrRecovery
		}
		seen[id] = true
		epochs[k.Epoch] = true
	}
	return nil
}
func checkHigh(m Manifest, digest string, trust Trust, high *HighWater) error {
	if m.Release < trust.MinimumRelease || m.KeyEpoch < trust.MinimumEpoch {
		return ErrRollback
	}
	if high != nil {
		if high.Release < trust.MinimumRelease || high.Release > MaxSequence || high.Epoch < trust.MinimumEpoch || high.Epoch > MaxSequence || !hashPattern.MatchString(high.ManifestSHA256) {
			return ErrRecovery
		}
		if m.Release < high.Release || m.KeyEpoch < high.Epoch || (m.Release == high.Release && digest != high.ManifestSHA256 && !renews(m, high)) {
			return ErrRollback
		}
	}
	return nil
}

// renews reports that a manifest is the accepted release signed again: the same
// artifact, issued no earlier, in a stream that allows it.
func renews(m Manifest, high *HighWater) bool {
	if !streams[m.StreamID].Renews || high.ArtifactSHA256 != m.Artifact.SHA256 {
		return false
	}
	before, e := timestamp(high.IssuedAt)
	if e != nil {
		return false
	}
	now, e := timestamp(m.IssuedAt)
	return e == nil && !now.Before(before)
}

// Verify authenticates before interpreting the manifest, rejects rollback before
// decoding the artifact, and never compiles untrusted input. lastReliable is the
// persisted greatest reliable observation; reliable=false always fails closed.
func Verify(raw []byte, trust Trust, high *HighWater, now, lastReliable time.Time, reliable bool, version Version) (*Candidate, error) {
	if !reliable || now.IsZero() || now.Before(lastReliable) {
		return nil, ErrClock
	}
	if e := trust.Validate(); e != nil {
		return nil, e
	}
	limits := streams[trust.StreamID]
	root, e := StrictObject(raw, limits.MaxEnvelope)
	if e != nil || !fields(root, "format", "manifest_base64", "signature", "artifact_base64") {
		return nil, ErrUntrusted
	}
	var envelope Envelope
	if json.Unmarshal(raw, &envelope) != nil || envelope.Format != EnvelopeFormat {
		return nil, ErrUntrusted
	}
	manifest, e := decode64(envelope.ManifestBase64, MaxManifest)
	if e != nil {
		return nil, e
	}
	signature, e := decode64(envelope.Signature, ed25519.SignatureSize)
	if e != nil || len(signature) != ed25519.SignatureSize {
		return nil, ErrUntrusted
	}
	var key *PinnedKey
	for i := range trust.Keys {
		k := &trust.Keys[i]
		if ed25519.Verify(k.PublicKey, framing(manifest), signature) {
			key = k
			break
		}
	}
	if key == nil {
		return nil, ErrUntrusted
	}
	if key.Revoked {
		return nil, ErrRevoked
	}
	m, e := parseManifest(manifest)
	if e != nil {
		return nil, e
	}
	if m.RegistryID != trust.RegistryID || m.StreamID != trust.StreamID || m.KeyID != Digest(key.PublicKey) || m.KeyEpoch != key.Epoch {
		return nil, ErrUntrusted
	}
	if !version.AtLeast(m.Artifact.MinimumEngineVersion) {
		return nil, ErrUnsupported
	}
	issued, _ := timestamp(m.IssuedAt)
	expires, _ := timestamp(m.ExpiresAt)
	if issued.After(now.Add(time.Minute)) {
		return nil, ErrUntrusted
	}
	if !now.Before(expires) {
		return nil, ErrExpired
	}
	digest := Digest(manifest)
	if e = checkHigh(m, digest, trust, high); e != nil {
		return nil, e
	}
	artifact, e := decode64(envelope.ArtifactBase64, limits.MaxArtifact)
	if e != nil || len(artifact) != m.Artifact.ByteLength || Digest(artifact) != m.Artifact.SHA256 {
		return nil, ErrUntrusted
	}
	return &Candidate{m, bytes.Clone(manifest), artifact, bytes.Clone(raw), digest}, nil
}

// SignManifest signs exact manifest bytes. The caller must separately authorize
// publication and validate the artifact in the constrained native worker.
func SignManifest(manifest, artifact []byte, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize || !bytes.Equal(key, ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])) {
		return nil, ErrUntrusted
	}
	m, e := parseManifest(manifest)
	if e != nil {
		return nil, e
	}
	if m.KeyID != KeyID(key.Public().(ed25519.PublicKey)) || len(artifact) != m.Artifact.ByteLength || Digest(artifact) != m.Artifact.SHA256 {
		return nil, ErrUntrusted
	}
	enc := base64.StdEncoding.EncodeToString
	raw, e := json.Marshal(Envelope{EnvelopeFormat, enc(manifest), enc(ed25519.Sign(key, framing(manifest))), enc(artifact)})
	if len(raw) > streams[m.StreamID].MaxEnvelope {
		return nil, ErrUntrusted
	}
	return raw, e
}

// Unpack returns a gzip artifact's content, refusing anything larger than limit
// or followed by a second member, so a small file cannot fill the memory.
func Unpack(artifact []byte, limit int) ([]byte, error) {
	src := bytes.NewReader(artifact)
	z, e := gzip.NewReader(src)
	if e != nil {
		return nil, ErrUntrusted
	}
	z.Multistream(false)
	b, e := io.ReadAll(io.LimitReader(z, int64(limit)+1))
	if e != nil || len(b) == 0 || len(b) > limit || src.Len() != 0 {
		return nil, ErrUntrusted
	}
	return b, nil
}
