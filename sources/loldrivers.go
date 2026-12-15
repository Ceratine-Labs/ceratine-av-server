package sources

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"regexp"
	"sort"
	"strings"
)

const loldriversLicence = "https://raw.githubusercontent.com/magicsword-io/LOLDrivers/HEAD/LICENSE"

type driverEntry struct {
	ID, Category string
	Tags         []string
	Commands     struct{ Description string }
	Samples      []driverSample `json:"KnownVulnerableSamples"`
}
type driverSample struct {
	SHA256       string
	Authentihash struct{ SHA256 string }
	About        struct {
		Filename, OriginalFilename, Company, Product string
	} `json:"ResearchEvidence"`
}

func readLOLDrivers(ctx context.Context, f *Fetcher, h *Haul) error {
	licence, err := f.text(ctx, loldriversLicence, 64<<10)
	if err != nil {
		return err
	}
	h.Licence = string(licence)
	sum := sha256.New()
	err = f.get(ctx, "https://www.loldrivers.io/api/drivers.json", func(r io.Reader) error {
		return parseLOLDrivers(io.TeeReader(r, sum), h)
	})
	h.Revision = hex.EncodeToString(sum.Sum(nil))
	return err
}

var fingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)

func parseLOLDrivers(r io.Reader, h *Haul) error {
	return each(r, func(d driverEntry) {
		if d.ID == "" {
			return
		}
		malicious := strings.EqualFold(d.Category, "malicious")
		file, products := "", map[string]int{}
		for _, t := range d.Tags {
			if file = strings.TrimSpace(t); file != "" {
				break
			}
		}
		var m []Match
		windows := false
		for _, s := range d.Samples {
			if !malicious && s.About.Company == "Microsoft Corporation" {
				// afd.sys, Defender's own ksld.sys and the like: Windows Update puts
				// them right, and an alarm on every computer helps nobody.
				h.LeftOut["Part of Windows"]++
				windows = true
				continue
			}
			name := firstOf(s.About.OriginalFilename, s.About.Filename, file)
			if file == "" {
				file = name
			}
			if p := Line(s.About.Product, 48); p != "" {
				products[p]++
			}
			note := Line(firstOf(s.About.Company, s.About.Product), 80)
			if v := strings.ToLower(s.SHA256); fingerprint.MatchString(v) {
				m = append(m, Match{Type: SHA256, Value: v, File: name, Note: note})
			}
			if v := strings.ToLower(s.Authentihash.SHA256); fingerprint.MatchString(v) {
				of := strings.ToLower(s.SHA256)
				if !fingerprint.MatchString(of) {
					of = ""
				}
				m = append(m, Match{Type: Authentihash, Value: v, File: name, Note: note, Files: of})
			}
		}
		if len(m) == 0 {
			if !windows {
				h.LeftOut["No fingerprint to match on"]++
			}
			return
		}
		t := Threat{Key: strings.ToLower(d.ID), Kind: Driver, Level: Medium, Matches: m, Reference: "https://www.loldrivers.io/drivers/" + strings.ToLower(d.ID) + "/"}
		t.Name = firstOf(file, "Unnamed driver")
		t.Slug = Slug(strings.TrimSuffix(strings.ToLower(t.Name), ".sys"))
		if p := commonest(products); p != "" && !strings.Contains(strings.ToLower(p), strings.TrimSuffix(strings.ToLower(file), ".sys")) {
			t.Name += " (" + p + ")"
		}
		t.About = Sentence(d.Commands.Description, 140)
		if malicious {
			t.Level = Critical
			if len(t.About) < 20 {
				t.About = "A driver made to attack: it switches protection off or hides other programs."
			}
		} else if len(t.About) < 20 {
			t.About = "A flawed driver. Intruders load it to reach Windows' core and switch antivirus off."
		}
		h.Threats = append(h.Threats, t)
	})
}

func firstOf(v ...string) string {
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}
func commonest(m map[string]int) string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		return m[names[i]] > m[names[j]] || m[names[i]] == m[names[j]] && names[i] < names[j]
	})
	if len(names) == 0 {
		return ""
	}
	return names[0]
}
