package sources

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"sort"
	"strings"
)

// The research sets: a repository of reports, each with the fingerprints of the
// files it is about. One report becomes one threat.

// report gathers one report's files while a repository is read.
type report struct {
	key, about, reference string
	// name is what the threat's id is made from; shown and titled are what people
	// see (names.go).
	name, shown string
	titled      bool
	rows        map[string]Match
	clean       map[string]bool
}
type reports struct {
	by map[string]*report
	h  *Haul
}

func (r *reports) at(key string) *report {
	v := r.by[key]
	if v == nil {
		v = &report{key: key, rows: map[string]Match{}, clean: map[string]bool{}}
		r.by[key] = v
	}
	return v
}

// add keeps the row that says most, and remembers a file the source itself
// calls clean.
func (v *report) add(rows []row) {
	for _, r := range rows {
		if r.clean {
			v.clean[r.hash] = true
			continue
		}
		old, ok := v.rows[r.hash]
		if !ok || old.File == "" && r.file != "" || old.Note == "" && r.note != "" {
			if r.file == "" {
				r.file = old.File
			}
			if r.note == "" {
				r.note = old.Note
			}
			v.rows[r.hash] = Match{Type: SHA256, Value: r.hash, File: r.file, Note: r.note}
		}
	}
}

// finish turns the reports into threats. A file the source calls clean in one
// report is clean in all of them.
func (r *reports) finish(who string) error {
	clean := map[string]bool{}
	for _, v := range r.by {
		for hash := range v.clean {
			clean[hash] = true
		}
	}
	for _, v := range r.by {
		v.name = strings.Trim(v.name, " –—-:")
		t := Threat{Key: v.key, Slug: Slug(v.name), Name: v.display(who), Kind: Malware, Level: Critical, About: v.about, Reference: v.reference}
		if t.About == "" {
			t.About = "Malicious files named in " + who + "'s research."
		}
		for hash, m := range v.rows {
			if !clean[hash] {
				t.Matches = append(t.Matches, m)
			}
		}
		if len(t.Matches) > 0 {
			r.h.Threats = append(r.h.Threats, t)
		}
	}
	if len(clean) > 0 {
		r.h.LeftOut["The source calls it clean"] += len(clean)
	}
	return nil
}

// research reads a repository: which of its files belong to which report is the
// only thing that differs from one publisher to the next.
func research(ctx context.Context, f *Fetcher, h *Haul, repo, licence, who string, read func(files map[string][]byte, r *reports) error) error {
	commit, files, err := f.repo(ctx, repo)
	if err != nil {
		return err
	}
	h.Revision, h.Licence = commit, string(files[licence])
	return parseResearch(files, h, who, read)
}
func parseResearch(files map[string][]byte, h *Haul, who string, read func(map[string][]byte, *reports) error) error {
	r := &reports{by: map[string]*report{}, h: h}
	if err := read(files, r); err != nil {
		return err
	}
	return r.finish(who)
}
func paths(files map[string][]byte) []string {
	out := make([]string, 0, len(files))
	for p := range files {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// row is a fingerprint as a report writes it down.
type row struct {
	hash, file, note string
	clean            bool
}

var (
	anyHash   = regexp.MustCompile(`(?:^|[^0-9A-Za-z/_=?%-])([0-9A-Fa-f]{64})(?:[^0-9A-Za-z/_%-]|$)`)
	otherHash = regexp.MustCompile(`\b[0-9A-Fa-f]{32,128}\b`)
	aFile     = regexp.MustCompile(`(?i)^[^\\/:*?"<>|]{1,120}\.(exe|dll|sys|msi|msix|ps1|psm1|bat|cmd|vbs|vbe|js|jse|jar|apk|py|sh|lnk|hta|chm|zip|rar|7z|iso|img|doc[xm]?|xls[xmb]?|ppt[xm]?|rtf|pdf|scr|cpl|ocx|bin|dat|tmp|so|elf|dylib|dmg|pkg|node|php|aspx?|jsp|html?|xll|cab|gz|tar|tgz)$`)
	saysClean = regexp.MustCompile(`(?i)^(?:a |the |an )?(?:vulnerable |abused |genuine |unmodified )*(?:legit|legitimate|clean|benign|genuine)\b`)
	justClean = regexp.MustCompile(`(?i)^(?:clean|clean file|benign|legitimate)$`)
	notClean  = regexp.MustCompile(`(?i)trojani[sz]ed|malicious|patched|infected|backdoor`)
	typeWord  = regexp.MustCompile(`(?i)^(file_?)?(hash(es)?|sha-?256|sha-?1|md5|file|filename|[a-z]+_sha256|n/?a|-|:|type|value)$`)
)

// rowsOf reads fingerprints out of a text or table, one line at a time, with
// what stands beside each. It takes no fingerprint out of an address, and it
// believes a source that calls a file clean, on the line or in the heading.
func rowsOf(text []byte) []row {
	var out []row
	cleanPart := false
	for _, line := range strings.Split(string(text), "\n") {
		line = strings.TrimSpace(strings.ReplaceAll(line, " ", " "))
		found := anyHash.FindAllStringSubmatch(line, -1)
		if len(found) == 0 {
			if heading := strings.TrimSpace(strings.Trim(line, "#=*:|` ")); heading != "" && isHeading(line) {
				cleanPart = saysClean.MatchString(heading)
			}
			continue
		}
		if strings.Contains(line, "://") && !strings.ContainsAny(line, ",|") {
			continue
		}
		file, note, clean := besides(line)
		for _, m := range found {
			out = append(out, row{strings.ToLower(m[1]), file, note, clean || cleanPart})
		}
	}
	return out
}
func isHeading(line string) bool {
	return strings.HasPrefix(line, "#") || strings.HasPrefix(line, "=") || strings.HasPrefix(line, "**") || strings.HasSuffix(line, ":")
}

// besides is the rest of a line: a file name when one stands there, and what is
// said.
func besides(line string) (file, note string, clean bool) {
	var notes []string
	for _, cell := range cells(line) {
		cell = strings.Trim(strings.TrimSpace(otherHash.ReplaceAllString(cell, " ")), "`+_*\"'[]–—- \t,;")
		cell = strings.TrimSuffix(strings.Join(strings.Fields(cell), " "), " (")
		if n := strings.Count(cell, "(") - strings.Count(cell, ")"); n != 0 {
			cell = strings.Trim(cell, "()")
		}
		if cell == "" || typeWord.MatchString(cell) {
			continue
		}
		if justClean.MatchString(cell) || saysClean.MatchString(cell) && !notClean.MatchString(line) {
			clean = true
		}
		if file == "" && aFile.MatchString(cell) {
			file = cell
			continue
		}
		notes = append(notes, cell)
	}
	return file, strings.Join(notes, ", "), clean
}

// cells splits a line of CSV, of a Markdown or AsciiDoc table, or of plain text
// with a dash. Commas inside quotes stay.
func cells(line string) []string {
	if strings.Count(line, "|") > 0 {
		return strings.Split(line, "|")
	}
	var out []string
	start, quoted := 0, false
	for i := 0; i < len(line); i++ {
		switch {
		case line[i] == '"':
			quoted = !quoted
		case !quoted && (line[i] == ',' || line[i] == '\t' || line[i] == ';'):
			out, start = append(out, line[start:i]), i+1
		case !quoted && strings.HasPrefix(line[i:], " - "):
			out, start = append(out, line[start:i]), i+3
		}
	}
	return append(out, line[start:])
}

// title makes a folder or file name readable: "Initial_Access_SEO_Poisoning".
func title(s string) string {
	s = strings.TrimSpace(strings.NewReplacer("_", " ").Replace(s))
	if !strings.Contains(s, " ") {
		s = strings.ReplaceAll(s, "-", " ")
	}
	if s == "" {
		return "Unnamed"
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

var dated = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[ _-]*`)

func tree(repo, dir string) string {
	return "https://github.com/" + repo + "/tree/HEAD/" + strings.ReplaceAll(dir, " ", "%20")
}

func readTalos(ctx context.Context, f *Fetcher, h *Haul) error {
	return research(ctx, f, h, "Cisco-Talos/IOCs", "LICENSE", "Cisco Talos", talos)
}

// talos: <year>/<month>/<report>.txt, and the same report as MISP or STIX JSON.
func talos(files map[string][]byte, r *reports) error {
	for _, p := range paths(files) {
		ext := path.Ext(p)
		if (ext != ".txt" && ext != ".json") || strings.Count(p, "/") != 2 {
			continue
		}
		base := strings.TrimSuffix(strings.TrimSuffix(p, ext), "-keyword")
		v := r.at(strings.ToLower(base))
		if v.name == "" {
			v.name = title(path.Base(base))
			v.called(v.name)
			v.reference = tree("Cisco-Talos/IOCs", p)
		}
		if ext == ".txt" {
			v.add(rowsOf(files[p]))
			continue
		}
		name, rows := structured(files[p])
		if name != "" {
			v.name = name
		}
		v.called(v.name)
		v.add(rows)
	}
	return nil
}

var stixHash = regexp.MustCompile(`(?i)hashes\.'?"?SHA-?256"?'?\s*=\s*'([0-9a-f]{64})'`)

// structured reads a MISP event or a STIX bundle: its title, and its SHA-256
// values where the format says a file's fingerprint stands.
func structured(raw []byte) (name string, rows []row) {
	var doc any
	if json.Unmarshal(raw, &doc) != nil {
		return "", nil
	}
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, x := range v {
				walk(x)
			}
		case map[string]any:
			if e, ok := v["Event"].(map[string]any); ok && name == "" {
				name = str(e, "info")
			}
			if str(v, "type") == "report" && name == "" {
				name = str(v, "name")
			}
			switch t := str(v, "type"); t {
			case "sha256", "filename|sha256":
				value, file := str(v, "value"), ""
				if a, b, two := strings.Cut(value, "|"); two {
					file, value = a, b
				}
				if value = strings.ToLower(value); fingerprint.MatchString(value) {
					note := str(v, "comment")
					if otherHash.MatchString(note) {
						note = ""
					}
					rows = append(rows, row{value, file[strings.LastIndexAny(file, `\/`)+1:], note, saysClean.MatchString(note) && !notClean.MatchString(note)})
				}
			case "indicator":
				for _, m := range stixHash.FindAllStringSubmatch(str(v, "pattern"), -1) {
					rows = append(rows, row{hash: strings.ToLower(m[1])})
				}
			case "file":
				if hs, ok := v["hashes"].(map[string]any); ok {
					if value := strings.ToLower(str(hs, "SHA-256")); fingerprint.MatchString(value) {
						rows = append(rows, row{hash: value, file: str(v, "name")})
					}
				}
			}
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(doc)
	return name, rows
}

func readESET(ctx context.Context, f *Fetcher, h *Haul) error {
	return research(ctx, f, h, "eset/malware-ioc", "LICENSE", "ESET", eset)
}

var (
	sha1Cell   = regexp.MustCompile(`\b[0-9A-Fa-f]{40}\b`)
	esetTitle  = regexp.MustCompile(`(?m)^=\s+(.+?)(?:\s*(?:[-—:]+\s*)?Indicators? of Compromise.*)?\s*$`)
	justSHA256 = regexp.MustCompile(`(?m)^[0-9A-Fa-f]{64}\s*$`)
	justSHA1   = regexp.MustCompile(`(?m)^[0-9A-Fa-f]{40}\s*$`)
)

// eset: a folder per report with samples.sha1 and samples.sha256, line for line
// the same files, and a README whose tables name them by SHA-1. The README is
// also where ESET says which of them are clean programs the malware abused.
func eset(files map[string][]byte, r *reports) error {
	for _, p := range paths(files) {
		dir, base := path.Split(p)
		dir = strings.TrimSuffix(dir, "/")
		if dir == "" {
			continue
		}
		v := r.at(strings.ToLower(dir))
		if v.name == "" {
			v.name, v.reference = title(path.Base(dir)), tree("eset/malware-ioc", dir)
			v.esetName(dir, files[dir+"/README.adoc"])
		}
		switch path.Ext(base) {
		case ".adoc":
			if m := esetTitle.FindSubmatch(files[p]); m != nil && strings.EqualFold(base, "README.adoc") {
				v.name = strings.Trim(string(m[1]), "_`* ")
			}
			v.add(tableRows(files[p]))
		case ".json":
			_, rows := structured(files[p])
			v.add(rows)
		case ".yar", ".yara":
			v.add(rowsOf(allowedRules(files[p], r.h.LeftOut)))
		case ".sha256":
			long := justSHA256.FindAllString(string(files[p]), -1)
			short := justSHA1.FindAllString(string(files[strings.TrimSuffix(p, ".sha256")+".sha1"]), -1)
			said := map[string]row{}
			// Both lists in alphabetical order are two lists, not one: then nothing
			// says which SHA-1 is which file.
			if len(long) == len(short) && !(sort.StringsAreSorted(long) && sort.StringsAreSorted(short) && len(long) > 2) {
				for _, doc := range []string{"README.adoc", "README.md"} {
					for _, x := range sha1Rows(files[dir+"/"+doc]) {
						said[x.hash] = x
					}
				}
			}
			var rows []row
			for i, hash := range long {
				x := row{}
				if len(said) > 0 {
					x = said[strings.ToLower(strings.TrimSpace(short[i]))]
				}
				x.hash = strings.ToLower(strings.TrimSpace(hash))
				rows = append(rows, x)
			}
			v.add(rows)
		}
	}
	return nil
}

// tableRows takes the fingerprints in a document's tables only: elsewhere a
// README also prints encryption keys and certificates of the same length.
func tableRows(text []byte) []row {
	var keep []string
	for _, line := range strings.Split(string(text), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "|") || !anyHash.MatchString(line) {
			keep = append(keep, line)
		}
	}
	return rowsOf([]byte(strings.Join(keep, "\n")))
}

// sha1Rows is what a README's tables say of each SHA-1.
func sha1Rows(text []byte) []row {
	var out []row
	cleanPart := false
	for _, line := range strings.Split(string(text), "\n") {
		line = strings.TrimSpace(line)
		m := sha1Cell.FindAllString(line, -1)
		if len(m) == 0 {
			if strings.HasPrefix(line, "=") {
				cleanPart = saysClean.MatchString(strings.Trim(line, "= "))
			}
			continue
		}
		file, note, clean := besides(line)
		for _, h := range m {
			out = append(out, row{strings.ToLower(h), file, note, clean || cleanPart})
		}
	}
	return out
}

func readWithSecure(ctx context.Context, f *Fetcher, h *Haul) error {
	return research(ctx, f, h, "WithSecureLabs/iocs", "LICENSE", "WithSecure", byFolder("WithSecureLabs/iocs", coined))
}
func readThreatLabz(ctx context.Context, f *Fetcher, h *Haul) error {
	return research(ctx, f, h, "ThreatLabz/iocs", "LICENSE", "Zscaler ThreatLabz", byFolder("ThreatLabz/iocs", func(string) bool { return true }))
}

// byFolder: every top folder is a report; its tables and rules name the files.
// isFamily tells a folder named after malware from one named after a report.
func byFolder(repo string, isFamily func(folder string) bool) func(map[string][]byte, *reports) error {
	return func(files map[string][]byte, r *reports) error {
		for _, p := range paths(files) {
			dir, _, ok := strings.Cut(p, "/")
			if !ok {
				continue
			}
			v := r.at(strings.ToLower(dir))
			if v.name == "" {
				v.name, v.reference = title(dir), tree(repo, dir)
				if v.called(v.name); isFamily(dir) {
					v.family(v.name)
				}
			}
			v.add(fileRows(p, files[p], r.h.LeftOut))
		}
		return nil
	}
}
func fileRows(p string, b []byte, left map[string]int) []row {
	switch path.Ext(p) {
	case ".csv", ".txt":
		return rowsOf(b)
	case ".md", ".adoc":
		return rowsOf(b)
	case ".json":
		_, rows := structured(b)
		return rows
	case ".yar", ".yara":
		return ruleRows(allowedRules(b, left))
	}
	return nil
}

var ruleHash = regexp.MustCompile(`(?i)^\s*(?:hash|sha_?256|sample|reference_?hash)\w*\s*=\s*"([0-9a-f]{64})"`)

// ruleRows takes the sample fingerprints a YARA rule's own description names,
// and none of the strings it looks for.
func ruleRows(text []byte) []row {
	var out []row
	name := ""
	for _, line := range strings.Split(string(text), "\n") {
		if m := ruleStart.FindString(line); m != "" {
			f := strings.Fields(m)
			name = f[len(f)-1]
		}
		if m := ruleHash.FindStringSubmatch(line); m != nil {
			out = append(out, row{hash: strings.ToLower(m[1]), note: strings.ReplaceAll(name, "_", " ")})
		}
	}
	return out
}

func readPRODAFT(ctx context.Context, f *Fetcher, h *Haul) error {
	return research(ctx, f, h, "prodaft/malware-ioc", "LICENSE", "PRODAFT", prodaft)
}

var firstHeading = regexp.MustCompile(`(?m)^#\s+(.+?)\s*(?:Indicators? of Compromise.*|\(?IOCs?\)?)?\s*$`)

// prodaft: a folder per group, with one or more Markdown reports in it.
func prodaft(files map[string][]byte, r *reports) error {
	malware := prodaftMalware(files["README.md"])
	for _, p := range paths(files) {
		dir, file, ok := strings.Cut(p, "/")
		if !ok {
			continue
		}
		key := strings.ToLower(dir)
		if ext := path.Ext(file); ext == ".md" && !strings.EqualFold(file, "README.md") {
			key = strings.ToLower(strings.TrimSuffix(p, ext))
		}
		rows := fileRows(p, files[p], r.h.LeftOut)
		if len(rows) == 0 {
			continue
		}
		v := r.at(key)
		if v.name == "" {
			v.name, v.reference = title(dir), tree("prodaft/malware-ioc", p)
			if m := firstHeading.FindSubmatch(files[p]); m != nil {
				// Two of them are named after the decryptor PRODAFT gives away; the
				// fingerprints are the ransomware's.
				v.name = strings.TrimSuffix(strings.Trim(string(m[1]), "#*`’ "), " Decryptor")
			}
			if v.called(v.name); malware[strings.ToLower(p)] {
				v.family(v.name)
			}
		}
		v.add(rows)
	}
	return nil
}

func readVolexity(ctx context.Context, f *Fetcher, h *Haul) error {
	return research(ctx, f, h, "volexity/threat-intel", "LICENSE.txt", "Volexity", volexity)
}

// volexity: <year>/<date> <report>/…
func volexity(files map[string][]byte, r *reports) error {
	for _, p := range paths(files) {
		part := strings.Split(p, "/")
		if len(part) < 3 || len(part[0]) != 4 {
			continue
		}
		dir := part[0] + "/" + part[1]
		v := r.at(strings.ToLower(dir))
		if v.name == "" {
			v.name, v.reference = title(strings.TrimLeft(dated.ReplaceAllString(part[1], ""), "- ")), tree("volexity/threat-intel", dir)
			v.called(v.name)
		}
		v.add(fileRows(p, files[p], r.h.LeftOut))
	}
	if len(r.by) == 0 {
		return errors.New("the reports are not where they were")
	}
	return nil
}
