package sources

import (
	"regexp"
	"sort"
	"strings"
)

// What a research set's threat is called. Some publishers name a folder after a
// malware family, and that is the threat's name. Others name it after a report,
// and "Chrome" or "SonicWall" would then read as if that product were the
// malware. Those names say what they are, in one pattern for every source:
// "Malware from Volexity's report: Ivanti Connect Secure".
//
// Which of the two it is, the source decides by how it names things:
//
//	Cisco Talos  always the report's title
//	Volexity     always the post's title: its README says so
//	ThreatLabz   always the family
//	PRODAFT      the family when its README lists it under "Malware"; its other
//	             lists are groups and the rest
//	ESET         the family or group when the README's title is the folder's own
//	             name, or starts with it and a colon; any other is an article's
//	WithSecure   the family when the folder is one coined name; several words, or a
//	             number in it, make a title

// family says the report's name is a malware family's, shown as it is.
func (v *report) family(name string) { v.shown, v.titled = name, false }

// called says the report's name is a title: shown behind whose report it is.
func (v *report) called(title string) { v.shown, v.titled = title, true }

// display is the threat's name on every screen. Its id comes from name, which
// stays what it was.
func (v *report) display(who string) string {
	shown := strings.Trim(v.shown, " –—-:")
	if !v.titled {
		return shown
	}
	return "Malware from " + who + "'s report: " + Line(series.ReplaceAllString(shown, ""), longTitle)
}

const (
	shortTitle = 48
	longTitle  = 60
)

// series is what Talos puts before the title itself.
var series = regexp.MustCompile(`(?i)^threat (spotlight|advisory)\s*[:-]\s*`)

var (
	esetHeading  = regexp.MustCompile(`(?m)^==?\s+(.+?)\s*$`)
	esetTail     = regexp.MustCompile(`(?i)\s*[-–—:]*\s*(indicators? of compromise.*|iocs?)$`)
	platform     = regexp.MustCompile(`(?i)^(win32|win64|win|linux|osx|macos|android)/`)
	variant      = regexp.MustCompile(`\.[A-Z]{1,3}$`)
	inBrackets   = regexp.MustCompile(`\s*\([^)]*\)`)
	alsoAWord    = regexp.MustCompile(`(?i)\s+(team|group|ransomware)$`)
	letters      = regexp.MustCompile(`[\p{L}\p{N}]+`)
	prodaftIndex = regexp.MustCompile(`\]\(\s*([^)\s]+?\.md)\s*\)`)
	humps        = regexp.MustCompile(`[A-Z]+(?:[a-z]+|\b)|[a-z]+`)
)

// esetName names an ESET report by its README's first heading and its folder.
func (v *report) esetName(dir string, readme []byte) {
	folder := dir[strings.LastIndexByte(dir, '/')+1:]
	m := esetHeading.FindSubmatch(readme)
	if m == nil {
		// A part of another report, without a word about itself.
		v.called(title(strings.ReplaceAll(strings.ReplaceAll(dir, "/", " "), "_", " ")))
		return
	}
	heading := strings.Trim(esetTail.ReplaceAllString(string(m[1]), ""), "_`* –—-:")
	if sameName(heading, folder) {
		v.family(heading)
		return
	}
	// "VajraSpy: A Patchwork of espionage apps": the name, and what is said of it.
	if before, _, ok := strings.Cut(heading, ": "); ok && sameName(before, folder) {
		v.family(before)
		return
	}
	heading = strings.TrimSuffix(heading, " report")
	if len([]rune(heading)) > shortTitle {
		// The folder is the short name of what the article is about, and the
		// article has it in its right spelling.
		if found := spelling(folder, heading); found != "" {
			heading = found
		}
	}
	v.called(heading)
}

// sameName: "Linux/CDRThief" and cdrthief, "Donot Team" and donot, "Gamarue
// (Andromeda)" and gamarue, "Lazarus NukeSped" and nukesped_lazarus.
func sameName(heading, folder string) bool {
	plain := func(s string) string {
		s = variant.ReplaceAllString(platform.ReplaceAllString(inBrackets.ReplaceAllString(s, ""), ""), "")
		return alsoAWord.ReplaceAllString(strings.ReplaceAll(s, "_", " "), "")
	}
	words := func(s string) []string { return letters.FindAllString(strings.ToLower(plain(s)), -1) }
	a, b := words(heading), words(folder)
	if strings.Join(a, "") == strings.Join(b, "") {
		return len(a) > 0
	}
	sort.Strings(a)
	sort.Strings(b)
	return strings.Join(a, " ") == strings.Join(b, " ")
}

// spelling finds a folder's name in a title as the title writes it.
func spelling(folder, title string) string {
	var parts []string
	for _, w := range letters.FindAllString(strings.ReplaceAll(folder, "_", " "), -1) {
		for _, r := range w {
			parts = append(parts, regexp.QuoteMeta(string(r)))
		}
	}
	if len(parts) < 4 {
		return ""
	}
	found := regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{N}])(` + strings.Join(parts, `[ ./-]?`) + `)(?:[^\p{L}\p{N}]|$)`).FindStringSubmatch(title)
	if found == nil {
		return ""
	}
	return found[1]
}

// prodaftMalware reads the index in PRODAFT's README: the pages under its
// "Malware" heading, by path.
func prodaftMalware(readme []byte) map[string]bool {
	out, in := map[string]bool{}, false
	for _, line := range strings.Split(string(readme), "\n") {
		if strings.HasPrefix(line, "#") {
			in = strings.EqualFold(strings.Trim(line, "# \r"), "Malware")
			continue
		}
		if m := prodaftIndex.FindStringSubmatch(line); in && m != nil {
			out[strings.ToLower(strings.ReplaceAll(m[1], "//", "/"))] = true
		}
	}
	return out
}

// coined tells whether a WithSecure folder is one made-up name (SILKLOADER,
// KeeLoader) and not a title (Initial_Access_SEO_Poisoning, MeetTheDucks,
// Andariel2025).
func coined(folder string) bool {
	return !strings.ContainsAny(folder, "_- 0123456789") && len(humps.FindAllString(folder, -1)) <= 2
}
