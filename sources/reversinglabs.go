package sources

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

const rlBlocklist = "yara/certificate/blocklist.yara"

func readReversingLabs(ctx context.Context, f *Fetcher, h *Haul) error {
	commit, files, err := f.repo(ctx, "reversinglabs/reversinglabs-yara-rules")
	if err != nil {
		return err
	}
	h.Revision, h.Licence = commit, string(files["LICENSE"])
	return parseCertificates(files[rlBlocklist], h)
}

var (
	rlName        = regexp.MustCompile(`^rule\s+(\w+)`)
	rlSerial      = regexp.MustCompile(`\.serial == "([0-9A-Fa-f:]+)"`)
	rlSubject     = regexp.MustCompile(`\.subject contains "((?:[^"\\]|\\.)*)"`)
	rlDescription = regexp.MustCompile(`(?m)^\s*description\s*=\s*"((?:[^"\\]|\\.)*)"`)
	rlEscape      = regexp.MustCompile(`\\+x([0-9A-Fa-f]{2})`)
)

// parseCertificates reads the certificate rules as data: each names a
// certificate's subject and serial. The rest of the rule language is not
// interpreted, and a rule that has another shape is left out and counted.
func parseCertificates(text []byte, h *Haul) error {
	if len(text) == 0 {
		return errors.New("the certificate list is not where it was")
	}
	text = allowedRules(text, h.LeftOut)
	starts := ruleStart.FindAllIndex(text, -1)
	for i, at := range starts {
		end := len(text)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		rule := text[at[0]:end]
		name, subject := rlName.FindSubmatch(rule), rlSubject.FindSubmatch(rule)
		serials := rlSerial.FindAllSubmatch(rule, -1)
		if name == nil || subject == nil || len(serials) == 0 {
			h.LeftOut["A rule of another shape"]++
			continue
		}
		who := Line(unescape(string(subject[1])), 90)
		t := Threat{Key: strings.ToLower(string(name[1])), Kind: Certificate, Level: High, Name: "Certificate of " + who, Slug: Slug(strings.TrimPrefix(strings.ToLower(string(name[1])), "cert_blocklist_")), Reference: "https://github.com/reversinglabs/reversinglabs-yara-rules/blob/HEAD/" + rlBlocklist}
		t.About = "Used to sign malware. The name on it was stolen, bought or made up."
		if d := rlDescription.FindSubmatch(rule); d != nil && !strings.HasPrefix(string(d[1]), "Certificate used for digitally signing malware") {
			t.About = Line(string(d[1]), 140)
		}
		for _, s := range serials {
			v := CleanSerial(string(s[1]))
			m := Match{Type: Serial, Value: v, File: who}
			if len(v) < 16 {
				// The rule also checks the subject; the list carries issuer and
				// serial only, and another authority may have given out "c15" too.
				m.Held = "Serial too short to match on its own"
			}
			t.Matches = append(t.Matches, m)
		}
		h.Threats = append(h.Threats, t)
	}
	return nil
}

// CleanSerial is a certificate's serial as the contract writes it: hex, lower
// case, no colons, no leading zeros.
func CleanSerial(s string) string {
	return strings.TrimLeft(strings.ToLower(strings.NewReplacer(":", "", " ", "", "-", "").Replace(s)), "0")
}

// unescape turns the rules' \\xE4\\xB8 back into the letters they stand for.
func unescape(s string) string {
	s = rlEscape.ReplaceAllStringFunc(s, func(m string) string {
		n, err := strconv.ParseUint(m[len(m)-2:], 16, 8)
		if err != nil {
			return m
		}
		return string([]byte{byte(n)})
	})
	return strings.Trim(strings.ReplaceAll(s, `\`, ""), `" `)
}
