// Package threatlist is the threat list as av.ceratine.com serves it: the
// artifact of the threats-v1 stream. AV-CONTRACT section 2 fixes every name.
package threatlist

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"time"

	"github.com/Ceratine-Labs/ceratine-av-server/release"
)

const Format = "ceratine-threats-v1"

// WarnAt is the unpacked size from which the page warns.
const WarnAt = 8 << 20

type Source struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Licence  string `json:"licence"`
	Notice   string `json:"notice"`
	URL      string `json:"url"`
	Revision string `json:"revision"`
}
type Threat struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Level     string `json:"level"`
	Source    string `json:"source"`
	About     string `json:"about"`
	Reference string `json:"reference"`
}
type Certificate struct {
	Serial string `json:"serial"`
	Issuer string `json:"issuer"`
	Threat string `json:"threat"`
}
type RemoteTool struct {
	Threat     string   `json:"threat"`
	Names      []string `json:"names"`
	Files      []string `json:"files"`
	Publishers []string `json:"publishers"`
	Domains    []string `json:"domains"`
}
type List struct {
	Format       string            `json:"format"`
	Release      uint64            `json:"release"`
	BuiltAt      string            `json:"built_at"`
	Sources      []Source          `json:"sources"`
	Threats      []Threat          `json:"threats"`
	SHA256       map[string]string `json:"sha256"`
	Authentihash map[string]string `json:"authentihash"`
	Certificates []Certificate     `json:"certificates"`
	RemoteTools  []RemoteTool      `json:"remote_tools"`
	Allowed      []string          `json:"allowed"`
}

// Content is a digest of everything but the number and the date, so the same
// content is recognised and never gets a second number.
func (l List) Content() (string, error) {
	l.Release, l.BuiltAt = 0, ""
	b, err := json.Marshal(l)
	if err != nil {
		return "", err
	}
	return release.Digest(b), nil
}

// Pack numbers and dates the list and returns the artifact: gzip of its JSON.
func (l List) Pack(number uint64, built time.Time) (artifact []byte, unpacked int, err error) {
	l.Format, l.Release, l.BuiltAt = Format, number, built.UTC().Format(time.RFC3339)
	b, err := json.Marshal(l)
	if err != nil {
		return nil, 0, err
	}
	if len(b) > release.MaxThreatList {
		return nil, len(b), errors.New("the threat list is larger than 16 MiB")
	}
	var out bytes.Buffer
	z, _ := gzip.NewWriterLevel(&out, gzip.BestCompression)
	if _, err = z.Write(b); err == nil {
		err = z.Close()
	}
	return out.Bytes(), len(b), err
}

// Open reads an artifact back.
func Open(artifact []byte) (List, error) {
	var l List
	b, err := release.Unpack(artifact, release.MaxThreatList)
	if err != nil {
		return l, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(&l); err != nil || l.Format != Format {
		return l, errors.New("not a threat list")
	}
	return l, nil
}
