// Package sources reads the public lists the threat database grows from. Each
// source is a small reader of one publisher's own files: it fetches them from
// one pinned host over TLS within fixed limits, and answers with entries. It
// knows nothing of the database, decides nothing about what is served, and runs
// nothing it downloads.
package sources

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The kinds and levels of AV-CONTRACT section 1.
const (
	Malware     = "malware"
	Driver      = "driver"
	Certificate = "certificate"
	RemoteTool  = "remote_tool"
	GoodFiles   = "known_good"

	Critical = "critical"
	High     = "high"
	Medium   = "medium"
	Low      = "low"
)

// What an entry is matched on.
const (
	SHA256       = "sha256"
	Authentihash = "authentihash"
	Serial       = "certificate"
	Name         = "name"
	File         = "file"
	Publisher    = "publisher"
	Domain       = "domain"
)

// Match is one thing a threat is recognised by.
type Match struct {
	Type  string `json:"t"`
	Value string `json:"v"`
	// Issuer belongs to a serial: the certificate's issuer, or empty.
	Issuer string `json:"i,omitempty"`
	// File is a file name the source gives the fingerprint, or a certificate's
	// subject. Shown and searched, never matched on.
	File string `json:"f,omitempty"`
	// Note is what the source says of this one, in a few words.
	Note string `json:"n,omitempty"`
	// Files are the SHA-256 of the files an Authenticode fingerprint stands for,
	// with spaces between: when one of them is known to be fine, so is it.
	Files string `json:"of,omitempty"`
	// Held says why the entry is kept but never served.
	Held string `json:"h,omitempty"`
}

// Threat is one thing a source names. Key is the source's own name for it and
// must stay the same from one refresh to the next.
type Threat struct {
	Key       string  `json:"key"`
	Slug      string  `json:"slug"`
	Name      string  `json:"name"`
	Kind      string  `json:"kind"`
	Level     string  `json:"level"`
	About     string  `json:"about"`
	Reference string  `json:"reference"`
	Matches   []Match `json:"matches"`
}

// Haul is one whole reading of a source.
type Haul struct {
	Revision string
	Bytes    int64
	Licence  string
	Threats  []Threat
	// Good is a sorted run of raw 32-byte fingerprints, for a known_good source.
	Good []byte
	// LeftOut counts what the reader did not take, by reason.
	LeftOut map[string]int
}

// Entries counts what a haul would put into the database.
func (h *Haul) Entries() int {
	n := len(h.Good) / 32
	for _, t := range h.Threats {
		n += len(t.Matches)
	}
	return n
}

// Source is one publisher.
type Source struct {
	ID, Name, Kind, Level, Licence, URL, Icon string
	// About is one short line for the page, Changed what we do to the data (the
	// licences ask for it).
	About, Changed string
	read           func(context.Context, *Fetcher, *Haul) error
}

//go:embed licences/*.txt
var licences embed.FS

// LicenceText is the licence we read and accepted, as it was on 15 December 2026.
func (s Source) LicenceText() string {
	b, _ := licences.ReadFile("licences/" + s.ID + ".txt")
	return string(b)
}

// SameLicence compares two licence texts, ignoring how their lines are broken.
func SameLicence(a, b string) bool {
	return strings.Join(strings.Fields(a), " ") == strings.Join(strings.Fields(b), " ")
}

// Read fetches the source and turns it into entries. Nothing of a failed
// reading is returned.
func (s Source) Read(ctx context.Context, f *Fetcher) (*Haul, error) {
	h := &Haul{LeftOut: map[string]int{}}
	if err := s.read(ctx, f, h); err != nil {
		return nil, err
	}
	h.Bytes = f.Read()
	if h.Entries() == 0 {
		return nil, errors.New("nothing in it could be read")
	}
	for i := range h.Threats {
		tidy(&h.Threats[i])
	}
	sort.Slice(h.Threats, func(i, j int) bool { return h.Threats[i].Key < h.Threats[j].Key })
	for i := 1; i < len(h.Threats); i++ {
		if h.Threats[i].Key == h.Threats[i-1].Key {
			return nil, errors.New("two entries share the name " + h.Threats[i].Key)
		}
	}
	return h, nil
}

const changed = "Ceratine takes the entries it can match on, shortens the texts and leaves out known good files."

// All is every source, in the order of the audit. NSRL is not here: it is a
// later step behind the same KnownGood seam.
var All = []Source{
	{ID: "lolrmm", Name: "LOLRMM", Kind: RemoteTool, Level: Low, Licence: "Apache-2.0", URL: "https://lolrmm.io", Icon: "tools.png", About: "Remote-control tools intruders use", Changed: changed, read: readLOLRMM},
	{ID: "loldrivers", Name: "LOLDrivers", Kind: Driver, Level: Critical, Licence: "Apache-2.0", URL: "https://www.loldrivers.io", Icon: "hardware.png", About: "Drivers abused to switch protection off", Changed: changed, read: readLOLDrivers},
	{ID: "reversinglabs", Name: "ReversingLabs", Kind: Certificate, Level: High, Licence: "MIT", URL: "https://github.com/reversinglabs/reversinglabs-yara-rules", Icon: "certificates.png", About: "Certificates used to sign malware", Changed: changed, read: readReversingLabs},
	{ID: "talos", Name: "Cisco Talos", Kind: Malware, Level: Critical, Licence: "CC0-1.0", URL: "https://github.com/Cisco-Talos/IOCs", Icon: "threats.svg", About: "Malicious files from Talos research", Changed: changed, read: readTalos},
	{ID: "eset", Name: "ESET", Kind: Malware, Level: Critical, Licence: "BSD-2-Clause", URL: "https://github.com/eset/malware-ioc", Icon: "threats.svg", About: "Malicious files from ESET research", Changed: changed, read: readESET},
	{ID: "withsecure", Name: "WithSecure", Kind: Malware, Level: Critical, Licence: "BSD-2-Clause", URL: "https://github.com/WithSecureLabs/iocs", Icon: "threats.svg", About: "Malicious files from WithSecure research", Changed: changed, read: readWithSecure},
	{ID: "prodaft", Name: "PRODAFT", Kind: Malware, Level: Critical, Licence: "MIT", URL: "https://github.com/prodaft/malware-ioc", Icon: "threats.svg", About: "Malicious files from PRODAFT research", Changed: changed, read: readPRODAFT},
	{ID: "threatlabz", Name: "ThreatLabz", Kind: Malware, Level: Critical, Licence: "MIT", URL: "https://github.com/ThreatLabz/iocs", Icon: "threats.svg", About: "Malicious files from Zscaler research", Changed: changed, read: readThreatLabz},
	{ID: "volexity", Name: "Volexity", Kind: Malware, Level: Critical, Licence: "BSD-2-Clause", URL: "https://github.com/volexity/threat-intel", Icon: "threats.svg", About: "Malicious files from Volexity research", Changed: changed, read: readVolexity},
	{ID: "misp", Name: "MISP warning lists", Kind: GoodFiles, Licence: "CC0-1.0", URL: "https://github.com/MISP/misp-warninglists", Icon: "ok.png", About: "Files known to be fine, Windows among them", Changed: "Ceratine takes the SHA-256 fingerprints of files.", read: readMISP},
}

// ByID finds a source.
func ByID(id string) (Source, bool) {
	for _, s := range All {
		if s.ID == id {
			return s, true
		}
	}
	return Source{}, false
}

var notSlug = regexp.MustCompile(`[^a-z0-9]+`)

// Slug is a name as it stands in a threat's id.
func Slug(s string) string {
	s = strings.Trim(notSlug.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(s) > 60 {
		s = strings.Trim(s[:60], "-")
	}
	if s == "" {
		s = "unnamed"
	}
	return s
}

// Line is text as one clean line of at most max runes, cut at a word.
func Line(s string, max int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	cut := string(r[:max-1])
	if i := strings.LastIndexByte(cut, ' '); i > max/2 {
		cut = cut[:i]
	}
	return strings.TrimRight(cut, " ,;:.-") + "…"
}

// Sentence is the first sentence of a text, as one line.
func Sentence(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	for i := 0; i+2 < len(s); i++ {
		// A stop, a space and a capital; "e.g. x" and "v1.2" are no end.
		if s[i] == '.' && s[i+1] == ' ' && i > 20 && (s[i+2] >= 'A' && s[i+2] <= 'Z') {
			s = s[:i+1]
			break
		}
	}
	return Line(s, max)
}

func tidy(t *Threat) {
	t.Name, t.About, t.Reference = Line(t.Name, 120), Line(t.About, 140), Line(t.Reference, 300)
	if !strings.HasPrefix(t.Reference, "https://") {
		t.Reference = ""
	}
	seen := map[Match]int{}
	kept := t.Matches[:0]
	for _, m := range t.Matches {
		m.File, m.Note = Line(m.File, 160), Line(m.Note, 160)
		id := Match{Type: m.Type, Value: m.Value, Issuer: m.Issuer}
		if m.Value == "" {
			continue
		}
		if at, ok := seen[id]; ok {
			if m.Files != "" && !strings.Contains(kept[at].Files, m.Files) {
				kept[at].Files = strings.TrimSpace(kept[at].Files + " " + m.Files)
			}
			continue
		}
		seen[id] = len(kept)
		kept = append(kept, m)
	}
	sort.Slice(kept, func(i, j int) bool {
		a, b := kept[i], kept[j]
		return a.Type < b.Type || a.Type == b.Type && (a.Value < b.Value || a.Value == b.Value && a.Issuer < b.Issuer)
	})
	t.Matches = kept
}

var noGood = regexp.MustCompile(`(?i)\b(NC|ND|SA|A?GPL\S*|non-?commercial)\b`)

// RefusedLicence tells whether a rule's own licence field rules it out for us,
// whatever its repository says.
func RefusedLicence(field string) bool { return noGood.MatchString(field) }

var licenceField = regexp.MustCompile(`(?im)^\s*licen[cs]e[a-z_]*\s*=\s*"((?:[^"\\]|\\.)*)"`)

// allowedRules returns a YARA file without the rules whose own licence refuses
// us. Rules are told apart by their opening line.
func allowedRules(text []byte, left map[string]int) []byte {
	starts := ruleStart.FindAllIndex(text, -1)
	if len(starts) == 0 {
		return text
	}
	out := bytes.Clone(text[:starts[0][0]])
	for i, at := range starts {
		end := len(text)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		rule := text[at[0]:end]
		if m := licenceField.FindSubmatch(rule); m != nil && RefusedLicence(string(m[1])) {
			left["Its own licence refuses us"]++
			continue
		}
		out = append(out, rule...)
	}
	return out
}

var ruleStart = regexp.MustCompile(`(?m)^(?:(?:private|global)\s+)*rule\s+\w+`)
