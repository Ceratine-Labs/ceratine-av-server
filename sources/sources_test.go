package sources

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// web plays every host we fetch from, over real TLS, from fixtures cut out of
// the sources' own files on 15 December 2026.
type web struct {
	server *httptest.Server
	files  map[string][]byte
	inner  http.RoundTripper
}

func (w *web) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Host", r.URL.Host)
	r.URL.Host = strings.TrimPrefix(w.server.URL, "https://")
	return w.inner.RoundTrip(r)
}

const commit = "0123456789abcdef0123456789abcdef01234567"

func newWeb(t *testing.T) *web {
	t.Helper()
	w := &web{files: map[string][]byte{}}
	w.server = httptest.NewTLSServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		b, ok := w.files[r.Header.Get("X-Host")+r.URL.Path]
		if !ok {
			http.NotFound(out, r)
			return
		}
		out.Write(b)
	}))
	w.inner = w.server.Client().Transport
	t.Cleanup(w.server.Close)
	read := func(p string) []byte {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	w.files["lolrmm.io/api/rmm_tools.json"] = read("testdata/lolrmm/rmm_tools.json")
	w.files["raw.githubusercontent.com/magicsword-io/LOLRMM/HEAD/LICENSE"] = read("licences/lolrmm.txt")
	w.files["www.loldrivers.io/api/drivers.json"] = read("testdata/loldrivers/drivers.json")
	w.files["raw.githubusercontent.com/magicsword-io/LOLDrivers/HEAD/LICENSE"] = read("licences/loldrivers.txt")
	for id, repo := range map[string]string{"reversinglabs": "reversinglabs/reversinglabs-yara-rules", "talos": "Cisco-Talos/IOCs", "eset": "eset/malware-ioc", "withsecure": "WithSecureLabs/iocs", "prodaft": "prodaft/malware-ioc", "threatlabz": "ThreatLabz/iocs", "volexity": "volexity/threat-intel"} {
		licence := "LICENSE"
		if id == "volexity" {
			licence = "LICENSE.txt"
		}
		w.repo(repo, archive(t, "testdata/"+id, map[string][]byte{licence: read("licences/" + id + ".txt"), "sample.exe": []byte("MZ never read")}))
	}
	w.repo("MISP/misp-warninglists", nil)
	base := "raw.githubusercontent.com/MISP/misp-warninglists/" + commit + "/"
	w.files[base+"README.md"] = []byte("# MISP warning lists\n\nlists\n\n" + string(read("licences/misp.txt")))
	for i, name := range mispLists {
		w.files[base+"lists/"+name+"/list.json"] = []byte(fmt.Sprintf(`{"description":"list","list":["%064X","not a hash","d41d8cd98f00b204e9800998ecf8427e"],"matching_attributes":["sha256"],"name":"list","version":1}`, 4-i/2))
	}
	return w
}
func (w *web) repo(name string, tgz []byte) {
	w.files["github.com/"+name+"/info/refs"] = []byte("001e# service=git-upload-pack\n0000015b" + commit + " HEAD\x00multi_ack symref=HEAD:refs/heads/main\n")
	w.files["codeload.github.com/"+name+"/tar.gz/"+commit] = tgz
}
func archive(t *testing.T, dir string, extra map[string][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	add := func(name string, body []byte) {
		if err := w.WriteHeader(&tar.Header{Name: "repo-main/" + name, Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		w.Write(body)
	}
	for name, body := range extra {
		add(name, body)
	}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		add(filepath.ToSlash(rel), body)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	z.Close()
	return b.Bytes()
}
func read(t *testing.T, w *web, id string) *Haul {
	t.Helper()
	s, ok := ByID(id)
	if !ok {
		t.Fatal(id)
	}
	h, err := s.Read(context.Background(), NewFetcher(w))
	if err != nil {
		t.Fatal(id, err)
	}
	if !SameLicence(h.Licence, s.LicenceText()) {
		t.Fatalf("%s: the licence was not read as the one accepted", id)
	}
	return h
}
func threat(t *testing.T, h *Haul, key string) Threat {
	t.Helper()
	for _, x := range h.Threats {
		if x.Key == key {
			return x
		}
	}
	t.Fatalf("no %q", key)
	return Threat{}
}
func values(x Threat, kind string) []string {
	out := []string{}
	for _, m := range x.Matches {
		if m.Type == kind {
			out = append(out, m.Value)
		}
	}
	return out
}
func match(x Threat, value string) (Match, bool) {
	for _, m := range x.Matches {
		if strings.HasPrefix(m.Value, value) {
			return m, true
		}
	}
	return Match{}, false
}

func TestRemoteTools(t *testing.T) {
	h := read(t, newWeb(t), "lolrmm")
	a := threat(t, h, "anydesk")
	if a.Kind != RemoteTool || a.Level != Low || a.Name != "AnyDesk" {
		t.Fatalf("%+v", a)
	}
	for kind, want := range map[string]string{Name: "AnyDesk", File: "anydesk.exe", Publisher: "AnyDesk Software GmbH", Domain: "*.net.anydesk.com"} {
		if !strings.Contains(strings.Join(values(a, kind), "|"), want) {
			t.Errorf("%s: %v has no %s", kind, values(a, kind), want)
		}
	}
	// Both of the list's "ISL Online" are one tool, and the remote desktop in
	// Windows itself is none.
	if h.LeftOut["Named twice, made one"] != 2 || h.LeftOut["Part of Windows"] != 1 {
		t.Error(h.LeftOut)
	}
	// The list puts "Microsoft Corporation" under CrossTec. As a sign, that would
	// name everything Microsoft makes.
	if p := values(threat(t, h, "crosstec-remote-control"), Publisher); len(p) != 0 {
		t.Error("publisher of other software", p)
	}
	if n := values(threat(t, h, "gotoassist-goto-resolve"), Name); strings.Join(n, "|") != "GoTo Resolve|GoToAssist" {
		t.Error(n)
	}
	for _, d := range values(threat(t, h, "nezha"), Domain) {
		if strings.HasSuffix(d, "github.com") {
			t.Error("shared host", d)
		}
	}
}
func TestCommonFileNamesNeverStandForATool(t *testing.T) {
	for raw, want := range map[string]string{
		`C:\Program Files\AnyDesk\AnyDesk.exe`: "anydesk.exe", `*\rustdesk*.exe`: "rustdesk*.exe",
		`C:\x\agent.exe`: "", `C:\x\setup.exe`: "", `C:\x\dwm.exe`: "", `C:\x\*`: "", `agent-*.exe`: "", `C:\x\wintun.dll`: "", `/opt/x/agent`: "",
	} {
		if got, _ := toolFile(raw); got != want {
			t.Errorf("%s: %q", raw, got)
		}
	}
}
func TestDrivers(t *testing.T) {
	h := read(t, newWeb(t), "loldrivers")
	bad := threat(t, h, "00561455-9da1-4f0c-8564-e4c99b716a74")
	if bad.Level != Critical || bad.Kind != Driver || len(values(bad, SHA256)) != 1 || len(values(bad, Authentihash)) != 1 {
		t.Fatalf("%+v", bad)
	}
	if m, ok := match(bad, "77cb09dc"); !ok || m.Type != Authentihash || m.Files != values(bad, SHA256)[0] {
		t.Errorf("the file behind an Authenticode fingerprint: %+v", m)
	}
	found := 0
	for _, x := range h.Threats {
		if x.Slug == "rtcore64" {
			found++
			if x.Level != Medium || len(values(x, SHA256)) == 0 {
				t.Errorf("%+v", x)
			}
		}
		if x.Slug == "afd" || x.Slug == "ksld" {
			t.Error("a part of Windows", x.Name)
		}
	}
	if found != 2 || h.LeftOut["Part of Windows"] == 0 || h.LeftOut["No fingerprint to match on"] == 0 {
		t.Error(found, h.LeftOut)
	}
}
func TestCertificates(t *testing.T) {
	h := read(t, newWeb(t), "reversinglabs")
	a := threat(t, h, "cert_blocklist_77019a082385e4b73f569569c9f87bb8")
	if m := a.Matches; len(m) != 1 || m[0].Value != "77019a082385e4b73f569569c9f87bb8" || m[0].File != "AND LLC" || m[0].Held != "" || a.Level != High {
		t.Fatalf("%+v", a)
	}
	if m := threat(t, h, "cert_blocklist_08aa03f385f870e3a6d243b74b1dadf6").Matches[0]; m.Value != "8aa03f385f870e3a6d243b74b1dadf6" || !strings.HasPrefix(m.File, "东莞市") {
		t.Fatalf("leading zero or name: %+v", m)
	}
	short := 0
	for _, x := range h.Threats {
		for _, m := range x.Matches {
			if len(m.Value) < 16 {
				short++
				if m.Held == "" {
					t.Error("a short serial would match other people's certificates", m.Value)
				}
			}
		}
	}
	if short == 0 {
		t.Error("no short serial in the fixture")
	}
}
func TestRuleWhoseOwnLicenceRefusesUs(t *testing.T) {
	rule := func(name, licence string) string {
		return "rule " + name + " {\n meta:\n  license = \"" + licence + "\"\n  hash1 = \"" + strings.Repeat(name[:1], 64) + "\"\n condition: true\n}\n"
	}
	h := &Haul{LeftOut: map[string]int{}}
	text := rule("aaa", "BSD 2-Clause") + rule("bbb", "CC BY-NC-SA 4.0") + "private " + rule("ccc", "GPL-3.0") + rule("ddd", "https://creativecommons.org/licenses/by-nc/4.0/") + rule("eee", "MIT")
	got := ruleRows(allowedRules([]byte(text), h.LeftOut))
	if len(got) != 2 || got[0].hash[0] != 'a' || got[1].hash[0] != 'e' || h.LeftOut["Its own licence refuses us"] != 3 {
		t.Fatal(got, h.LeftOut)
	}
}
func TestTalos(t *testing.T) {
	h := read(t, newWeb(t), "talos")
	// The text and the JSON of one report are one threat, whatever their case.
	a := threat(t, h, "2026/01/uat-7290")
	if a.Name != "Malware from Cisco Talos's report: UAT-7290 targets high value telecommunications…" || a.Slug != "uat-7290-targets-high-value-telecommunications-infrastructur" || len(a.Matches) < 3 {
		t.Fatalf("%+v", a)
	}
	if n := len(threat(t, h, "2023/07/reddriver").Matches); n < 10 {
		t.Fatal("MISP event", n)
	}
	b := threat(t, h, "2022/10/alchimist-offensive-framework")
	// Once as a line of its own; the same digits inside an address do not count.
	if _, ok := match(b, "21774b77"); !ok {
		t.Fatal("missing")
	}
	if rows := rowsOf([]byte("http://45.32.132.166/fs21774b77bbf7739178beefe647e7ec757b08367c2a2db6b5bbc0d2982310ef12\nhttps://example.com/21774b77bbf7739178beefe647e7ec757b08367c2a2db6b5bbc0d2982310ef12\n0x21774b77bbf7739178beefe647e7ec757b08367c2a2db6b5bbc0d2982310ef12")); len(rows) != 0 {
		t.Fatal("took a fingerprint out of an address", rows)
	}
}
func TestESETSaysWhichFilesAreClean(t *testing.T) {
	h := read(t, newWeb(t), "eset")
	a := threat(t, h, "agrius")
	if a.Name != "Agrius" || len(a.Matches) != 6 || h.LeftOut["The source calls it clean"] != 1 {
		t.Fatalf("%d %v", len(a.Matches), h.LeftOut)
	}
	// host2ip.exe, the third of seven, is marked _clean_ in the README.
	if _, ok := match(a, "5f3b84ad"); !ok {
		t.Error("a wrong one was left out")
	}
	named := 0
	for _, m := range a.Matches {
		if m.File != "" && m.Note != "" {
			named++
		}
	}
	if named < 4 {
		t.Error("names from the README", named)
	}
	// Two lists that are each in alphabetical order do not go together line by
	// line: proven wrong for this one against the NSRL.
	for _, m := range threat(t, h, "gelsemium").Matches {
		if m.File != "" || m.Note != "" {
			t.Fatal("named by a wrong line", m)
		}
	}
	for _, x := range h.Threats {
		if _, ok := match(x, "c097cf17"); ok {
			t.Error("an encryption key is no file")
		}
	}
}
func TestTheOtherResearchSets(t *testing.T) {
	w := newWeb(t)
	h := read(t, w, "withsecure")
	if m, ok := match(threat(t, h, "andariel2025"), "0f85bfc8"); !ok || m.Note != "GopherRAT binary" {
		t.Errorf("%+v", m)
	}
	if m := threat(t, h, "tanglecrypt").Matches[0]; m.File == "" {
		t.Errorf("%+v", m)
	}
	for _, x := range h.Threats {
		if x.Key == "ducktail" {
			t.Error("a string a rule looks for is no file's fingerprint")
		}
	}
	h = read(t, w, "prodaft")
	if m, ok := match(threat(t, h, "kurisu"), "73a24092"); !ok || m.File != "Bit.exe" {
		t.Errorf("%+v", m)
	}
	if x := threat(t, h, "savageladybug/sshbackdoor"); x.Name != "Malware from PRODAFT's report: SSH-Based Backdoor" || x.Slug != "ssh-based-backdoor" || len(x.Matches) < 6 {
		t.Errorf("%+v", x)
	}
	if m, ok := match(threat(t, read(t, w, "threatlabz"), "pryntstealer"), "d8469e32"); !ok || m.Note != "PryntStealer" {
		t.Errorf("%+v", m)
	}
	if x := threat(t, read(t, w, "volexity"), "2024/2024-11-15 brazenbamboo"); x.Name != "Malware from Volexity's report: BrazenBamboo" || x.Slug != "brazenbamboo" || len(x.Matches) < 20 {
		t.Errorf("%s %d", x.Name, len(x.Matches))
	}
}

// A report's title is never shown as if it were the malware's name, and a
// family's name stays. The titles are the sources' own, of 15 December 2026.
func TestNamesSayWhatTheyAre(t *testing.T) {
	for _, c := range []struct{ dir, readme, want string }{
		{"agrius", "= Agrius Indicators of Compromise", "Agrius"},
		{"ace_cryptor", "= AceCryptor -- Indicators of Compromise", "AceCryptor"},
		{"cdrthief", "= Linux/CDRThief -- Indicators of Compromise", "Linux/CDRThief"},
		{"donot", "= Donot Team -- Indicators of Compromise", "Donot Team"},
		{"gamarue", "= Gamarue (Andromeda) Indicators of Compromise", "Gamarue (Andromeda)"},
		{"nukesped_lazarus", "= Lazarus NukeSped IoCs", "Lazarus NukeSped"},
		{"evasive_panda", "= Evasive Panda –- Indicators of Compromise", "Evasive Panda"},
		{"silver_fox", "== Silver Fox – Indicators of Compromise", "Silver Fox"},
		{"vajraspy", "= VajraSpy: A Patchwork of espionage apps –- Indicators of Compromise", "VajraSpy"},
		{"exchange_exploitation", "= Microsoft Exchange Exploitation Indicators of Compromise", "Malware from ESET's report: Microsoft Exchange Exploitation"},
		{"badiis", "= Native IIS malware -- Indicators of Compromise", "Malware from ESET's report: Native IIS malware"},
		{"evilvideo", "= Cursed tapes: Exploiting the EvilVideo vulnerability in Telegram for Android - Indicators of Compromise", "Malware from ESET's report: EvilVideo"},
		{"quarterly_reports/2020_q2", "= Q2 2020 report\n\ntext", "Malware from ESET's report: Q2 2020"},
		{"stantinko/cryptominer", "", "Malware from ESET's report: Stantinko cryptominer"},
	} {
		v := &report{}
		if v.esetName(c.dir, []byte(c.readme)); v.display("ESET") != c.want {
			t.Errorf("%s: %q, want %q", c.dir, v.display("ESET"), c.want)
		}
	}
	for folder, want := range map[string]bool{"SILKLOADER": true, "KeeLoader": true, "TamperedChef": true, "Kapeka": true, "Initial_Access_SEO_Poisoning": false, "MeetTheDucks": false, "Andariel2025": false, "FIN7VEEAM": false} {
		if coined(folder) != want {
			t.Error(folder)
		}
	}
	w := newWeb(t)
	if x := threat(t, read(t, w, "withsecure"), "tanglecrypt"); x.Name != "TangleCrypt" {
		t.Error(x.Name)
	}
	if x := threat(t, read(t, w, "withsecure"), "andariel2025"); x.Name != "Malware from WithSecure's report: Andariel2025" || x.Slug != "andariel2025" {
		t.Error(x.Name, x.Slug)
	}
	// PRODAFT's own index puts Kurisu under "Malware".
	if x := threat(t, read(t, w, "prodaft"), "kurisu"); x.Name != "Kurisu & Vertex" {
		t.Error(x.Name)
	}
	if x := threat(t, read(t, w, "threatlabz"), "pryntstealer"); x.Name != "Pryntstealer" {
		t.Error(x.Name)
	}
}
func TestAHeadingOrALineThatCallsAFileClean(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	rows := rowsOf([]byte("# Legitimate files used for sideloading the malicious DLLs\n" + h("a") + "\n# Malicious DLL files\n" + h("b") + "\n" + h("c") + " - Legitimate vulnerable driver\n" + h("d") + ", side-loaded by the legitimate colorcpl.exe\n| " + h("e") + " | vlc.exe | clean |\n" + h("f") + " - legitimate installer, trojanized\n"))
	want := "a1 b0 c1 d0 e1 f0"
	var got []string
	for _, r := range rows {
		n := "0"
		if r.clean {
			n = "1"
		}
		got = append(got, r.hash[:1]+n)
	}
	if strings.Join(got, " ") != want {
		t.Fatal(got)
	}
}
func TestWarningListsAndKnownGood(t *testing.T) {
	h := read(t, newWeb(t), "misp")
	if len(h.Good) != 3*32 || len(h.Threats) != 0 {
		t.Fatal(len(h.Good))
	}
	var want [32]byte
	want[31] = 3
	k := InMemory("MISP", h.Good)
	if who, ok, err := k.Has(want); !ok || err != nil || who != "MISP" {
		t.Fatal(who, ok, err)
	}
	want[31] = 9
	if _, ok, _ := k.Has(want); ok {
		t.Fatal("found what is not there")
	}
	// The seam for NSRL: a sorted file on disk, of any size, behind one method.
	var all []byte
	for i := 0; i < 5000; i++ {
		s := sha256.Sum256([]byte(fmt.Sprint(i)))
		all = append(all, s[:]...)
	}
	p := filepath.Join(t.TempDir(), "nsrl.bin")
	if err := os.WriteFile(p, SortHashes(all), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenHashFile("NIST NSRL", p)
	if err != nil {
		t.Fatal(err)
	}
	both := Several{OwnGood(), f}
	for i := 0; i < 5000; i++ {
		if who, ok, err := both.Has(sha256.Sum256([]byte(fmt.Sprint(i)))); !ok || err != nil || who != "NIST NSRL" {
			t.Fatal(i, who, ok, err)
		}
	}
	if _, ok, _ := both.Has(sha256.Sum256([]byte("no"))); ok {
		t.Fatal("found what is not there")
	}
	os.WriteFile(p, []byte("short"), 0600)
	if _, err = OpenHashFile("x", p); err == nil {
		t.Fatal("took a file of another shape")
	}
	if len(OwnGoodFiles()) != 211 {
		t.Fatal("our own list", len(OwnGoodFiles()))
	}
	b, _ := hex.DecodeString("a9affdcdb398d437e2e1cd9bc1ccf2d101d79fc6d87e95e960e50847a141faa4")
	if _, ok, _ := both.Has([32]byte(b)); !ok {
		t.Fatal("PsExec")
	}
}
func TestAReadingThatGoesWrongIsNoReading(t *testing.T) {
	s, _ := ByID("talos")
	at := "codeload.github.com/Cisco-Talos/IOCs/tar.gz/" + commit
	for name, spoil := range map[string]func(*web){
		"cut short":    func(w *web) { w.files[at] = w.files[at][:len(w.files[at])-200] },
		"no archive":   func(w *web) { w.files[at] = []byte("<html>") },
		"gone":         func(w *web) { delete(w.files, at) },
		"no version":   func(w *web) { w.files["github.com/Cisco-Talos/IOCs/info/refs"] = []byte("nothing") },
		"nothing read": func(w *web) { w.files[at] = archive(t, "licences", nil) },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWeb(t)
			spoil(w)
			if h, err := s.Read(context.Background(), NewFetcher(w)); err == nil || h != nil {
				t.Fatal("accepted")
			} else {
				t.Log(err)
			}
		})
	}
	// A list that ends in the middle of an entry.
	w := newWeb(t)
	b := w.files["www.loldrivers.io/api/drivers.json"]
	w.files["www.loldrivers.io/api/drivers.json"] = b[:len(b)/2]
	s, _ = ByID("loldrivers")
	if _, err := s.Read(context.Background(), NewFetcher(w)); err == nil {
		t.Fatal("half a list accepted")
	}
}
func TestTheFetcherStaysWithItsHosts(t *testing.T) {
	moved := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://lolrmm.io/elsewhere", 302)
	}))
	defer moved.Close()
	w := &web{server: moved, inner: moved.Client().Transport}
	if _, err := NewFetcher(w).text(context.Background(), "https://lolrmm.io/x", 10); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatal("followed a redirect", err)
	}
	for _, u := range []string{"http://lolrmm.io/x", "https://example.com/", "https://lolrmm.io.example.com/", "https://u:p@lolrmm.io/", "https://lolrmm.io:8443/", "file:///etc/passwd"} {
		if err := NewFetcher(w).get(context.Background(), u, func(io.Reader) error { return nil }); err == nil {
			t.Error(u)
		}
	}
	// A certificate nobody vouches for.
	stranger := &web{server: moved, inner: &http.Transport{}}
	if _, err := NewFetcher(stranger).text(context.Background(), "https://lolrmm.io/x", 10); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatal(err)
	}
	big := newWeb(t)
	big.files["lolrmm.io/big"] = bytes.Repeat([]byte("x"), 1000)
	if _, err := NewFetcher(big).text(context.Background(), "https://lolrmm.io/big", 999); err == nil {
		t.Fatal("past the limit")
	}
}
