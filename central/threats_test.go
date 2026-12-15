package central

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ceratine-Labs/ceratine-av-server/release"
	"github.com/Ceratine-Labs/ceratine-av-server/sources"
	"github.com/Ceratine-Labs/ceratine-av-server/threatlist"
)

// fake answers for the internet: one small repository, and 404 for the rest.
type fake struct {
	sync.Mutex
	files map[string][]byte
}

func (f *fake) RoundTrip(r *http.Request) (*http.Response, error) {
	f.Lock()
	defer f.Unlock()
	b, ok := f.files[r.URL.Host+r.URL.Path]
	status := 200
	if !ok {
		status = 404
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
}
func fakeSources(t *testing.T) *fake { return &fake{files: map[string][]byte{}} }

// threatlabz publishes a repository: folder and file to text.
func (f *fake) threatlabz(t *testing.T, files map[string]string) {
	t.Helper()
	licence, err := os.ReadFile("../sources/licences/threatlabz.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["LICENSE"]; !ok {
		files["LICENSE"] = string(licence)
	}
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for name, text := range files {
		w.WriteHeader(&tar.Header{Name: "iocs-x/" + name, Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(text))})
		w.Write([]byte(text))
	}
	w.Close()
	z.Close()
	commit := digest(b.Bytes())[:40]
	f.Lock()
	defer f.Unlock()
	f.files["github.com/ThreatLabz/iocs/info/refs"] = []byte("001e# service=git-upload-pack\n0000015b" + commit + " HEAD\x00multi_ack\n")
	f.files["codeload.github.com/ThreatLabz/iocs/tar.gz/"+commit] = b.Bytes()
}
func hashOf(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func lines(prefix string, from, to int) string {
	var b strings.Builder
	for i := from; i < to; i++ {
		fmt.Fprintf(&b, "%s,%s number %d\n", hashOf(fmt.Sprint(prefix, i)), prefix, i)
	}
	return b.String()
}

type bench struct {
	*Store
	t   *testing.T
	web *fake
	p   Principal
	pub *Publisher
	src sources.Source
}

func newBench(t *testing.T) *bench {
	s := testStore(t)
	b := &bench{Store: s, t: t, web: fakeSources(t), p: grant(t, s, "administrator", "admin"), pub: testPublisher(t, s)}
	b.src, _ = sources.ByID("threatlabz")
	if err := s.EnsureSources(context.Background()); err != nil {
		t.Fatal(err)
	}
	return b
}
func (b *bench) read(want string) RefreshRow {
	b.t.Helper()
	id, state, err := b.Refresh(context.Background(), b.src, b.web, "keeper")
	if (err != nil) != (want == "failed") || state != want {
		b.t.Fatalf("state %s, want %s: %v", state, want, err)
	}
	r, err := b.refreshes(context.Background(), "WHERE r.id=$1", id)
	if err != nil || len(r) != 1 {
		b.t.Fatal(err)
	}
	return r[0]
}
func (b *bench) ok(err error) {
	b.t.Helper()
	if err != nil {
		b.t.Fatal(err)
	}
}
func (b *bench) publish() threatlist.List {
	b.t.Helper()
	b.ok(b.Publish(context.Background(), b.pub, "test"))
	return b.list()
}
func (b *bench) list() threatlist.List {
	b.t.Helper()
	var envelope []byte
	b.ok(b.DB.QueryRow(context.Background(), `SELECT envelope FROM threat_list_signatures ORDER BY release DESC,issued_at DESC LIMIT 1`).Scan(&envelope))
	k, err := b.Keys(context.Background())
	b.ok(err)
	// The reading side, as the client does it.
	c, err := release.Verify(envelope, k.Trust(release.ThreatStream, 1), nil, time.Now(), time.Time{}, true, release.Version{})
	b.ok(err)
	l, err := threatlist.Open(c.Artifact())
	b.ok(err)
	if l.Release != c.Manifest().Release {
		b.t.Fatal("the number inside is not the number outside")
	}
	return l
}

func TestASourceFromFirstImportToUndo(t *testing.T) {
	b := newBench(t)
	ctx := context.Background()
	fine := "a9affdcdb398d437e2e1cd9bc1ccf2d101d79fc6d87e95e960e50847a141faa4"
	b.web.threatlabz(t, map[string]string{"emotet/hashes.txt": lines("emotet", 0, 20) + fine + ",psexec\n", "qakbot/hashes.txt": lines("qakbot", 0, 10)})

	first := b.read("waiting")
	if first.Reason != "First import" || first.LeftOut["Known good files: kept, never served"] != 1 || first.Entries != 31 || first.Added != 31 {
		t.Fatalf("%+v", first)
	}
	if err := b.Publish(ctx, b.pub, "nothing yet"); err != nil {
		t.Fatal(err)
	}
	if l, err := b.List(ctx); err != nil || l != nil {
		t.Fatal("a list of nothing", err)
	}
	b.ok(b.Accept(ctx, b.p, "threatlabz", first.ID))
	if err := b.Accept(ctx, b.p, "threatlabz", first.ID); err != ErrConflict {
		t.Fatal("accepted twice", err)
	}
	l := b.publish()
	// PsExec stays in the database, marked, and is not served.
	if l.Release != 1 || len(l.SHA256) != 30 || l.SHA256[fine] != "" || l.SHA256[hashOf("emotet3")] != "threatlabz:emotet" || len(l.Threats) != 2 {
		t.Fatalf("%d %d", l.Release, len(l.SHA256))
	}
	if len(l.Sources) != 1 || l.Sources[0].Licence != "MIT" || !strings.Contains(l.Sources[0].Notice, "Zscaler ThreatLabz") || l.Sources[0].Revision == "" {
		t.Fatalf("%+v", l.Sources)
	}

	// The same again is no news, and no new number.
	if r := b.read("unchanged"); r.Added != 0 || r.Removed != 0 {
		t.Fatalf("%+v", r)
	}
	if l = b.publish(); l.Release != 1 {
		t.Fatal("a new number for the same content", l.Release)
	}

	// A little more goes live without a person.
	b.web.threatlabz(t, map[string]string{"emotet/hashes.txt": lines("emotet", 1, 24) + fine + ",psexec\n", "qakbot/hashes.txt": lines("qakbot", 0, 10)})
	r := b.read("live")
	if r.Added != 4 || r.Removed != 1 || len(r.Sample) != 2 {
		t.Fatalf("%+v", r)
	}
	l = b.publish()
	if l.Release != 2 || l.SHA256[hashOf("emotet0")] != "" || l.SHA256[hashOf("emotet23")] != "threatlabz:emotet" {
		t.Fatal("second release", l.Release)
	}
	// What it dropped is withdrawn, never deleted.
	var gone *time.Time
	b.ok(b.DB.QueryRow(ctx, `SELECT withdrawn_at FROM entries WHERE value=$1`, hashOf("emotet0")).Scan(&gone))
	if gone == nil {
		t.Fatal("not withdrawn")
	}

	// Half of it gone waits, and what was live keeps being served.
	b.web.threatlabz(t, map[string]string{"emotet/hashes.txt": lines("emotet", 1, 12), "qakbot/hashes.txt": lines("qakbot", 0, 10)})
	shrunk := b.read("waiting")
	if shrunk.Reason != "It shrank by 38%" {
		t.Fatal(shrunk.Reason)
	}
	if l = b.publish(); l.Release != 2 {
		t.Fatal("what waits was served")
	}
	// Twice as much waits too, and takes its place.
	b.web.threatlabz(t, map[string]string{"emotet/hashes.txt": lines("emotet", 1, 60), "qakbot/hashes.txt": lines("qakbot", 0, 10)})
	if r = b.read("waiting"); r.Reason != "It grew by 105%" {
		t.Fatal(r.Reason)
	}
	if err := b.Accept(ctx, b.p, "threatlabz", shrunk.ID); err != ErrConflict {
		t.Fatal("accepted one a newer had replaced", err)
	}
	// Another list of the same size is no small change.
	b.web.threatlabz(t, map[string]string{"emotet/hashes.txt": lines("something else", 0, 24), "qakbot/hashes.txt": lines("qakbot", 0, 10)})
	if other := b.read("waiting"); other.Reason != "It shrank by 70%" {
		t.Fatal(other.Reason)
	}
	b.web.threatlabz(t, map[string]string{"emotet/hashes.txt": lines("emotet", 1, 60), "qakbot/hashes.txt": lines("qakbot", 0, 10)})
	r = b.read("waiting")
	b.ok(b.Accept(ctx, b.p, "threatlabz", r.ID))
	if l = b.publish(); l.Release != 3 || len(l.SHA256) != 69 {
		t.Fatal(l.Release, len(l.SHA256))
	}

	// Undo: the content of release 2 under a higher number.
	b.ok(b.Undo(ctx, b.p, "threatlabz"))
	l = b.publish()
	if l.Release != 4 || l.SHA256[hashOf("emotet50")] != "" || l.SHA256[hashOf("emotet23")] == "" || len(l.SHA256) != 33 {
		t.Fatal("undo", l.Release, len(l.SHA256))
	}
	// The undone one does not sneak back next week.
	if r = b.read("waiting"); !strings.Contains(r.Reason, "You undid this one") {
		t.Fatal(r.Reason)
	}
}

func TestWhatHoldsARefresh(t *testing.T) {
	b := newBench(t)
	ctx := context.Background()
	start := map[string]string{"emotet/hashes.txt": lines("emotet", 0, 20)}
	b.web.threatlabz(t, start)
	b.ok(b.Accept(ctx, b.p, "threatlabz", b.read("waiting").ID))
	b.publish()

	// Another licence.
	b.web.threatlabz(t, map[string]string{"emotet/hashes.txt": lines("emotet", 0, 21), "LICENSE": "For research only."})
	r := b.read("waiting")
	if r.Reason != "The licence changed" {
		t.Fatal(r.Reason)
	}
	// Once a person accepts it, that text is the one to compare with.
	b.ok(b.Accept(ctx, b.p, "threatlabz", r.ID))
	b.web.threatlabz(t, map[string]string{"emotet/hashes.txt": lines("emotet", 0, 22), "LICENSE": "For  research\nonly."})
	b.read("live")

	// A new one that we know is fine, and a new one a person allowed.
	with := func(extra string) map[string]string {
		return map[string]string{"emotet/hashes.txt": lines("emotet", 0, 22) + extra, "LICENSE": "For research only."}
	}
	b.web.threatlabz(t, with("cc0ff0eb1dc3f5188ae6300faef32bf5beeba4bdd6e8e445a9184072096b713b,dropper\n"))
	if r = b.read("waiting"); r.Reason != "1 new one is a known good file" {
		t.Fatal(r.Reason)
	}
	b.ok(b.Allow(ctx, b.p, []string{hashOf("ours")}, "Our own tool", "We made it"))
	b.web.threatlabz(t, with(hashOf("ours")+",x\n"))
	r = b.read("waiting")
	if r.Reason != "1 new one is on our allowed list" {
		t.Fatal(r.Reason)
	}
	// Accepted, it is in the database and still never served; next week it is no
	// longer new and holds nothing up.
	b.ok(b.Accept(ctx, b.p, "threatlabz", r.ID))
	l := b.publish()
	if l.SHA256[hashOf("ours")] != "" || len(l.Allowed) != 1 || l.Allowed[0] != hashOf("ours") {
		t.Fatal("an allowed file is served")
	}
	b.web.threatlabz(t, with(hashOf("ours")+",x\n"+hashOf("more")+",y\n"))
	b.read("live")

	// The source away, or broken: what was live stays.
	before := b.publish()
	b.web.Lock()
	b.web.files = map[string][]byte{}
	b.web.Unlock()
	if r = b.read("failed"); r.Reason != "Answer 404 from github.com" {
		t.Fatal(r.Reason)
	}
	if after := b.publish(); after.Release != before.Release {
		t.Fatal("a failed refresh changed the list")
	}
	var next time.Time
	b.ok(b.DB.QueryRow(ctx, `SELECT next_at FROM sources WHERE id='threatlabz'`).Scan(&next))
	if d := time.Until(next); d < 23*time.Hour || d > 25*time.Hour {
		t.Fatal("another try", d)
	}

	// Off: nothing of it is served. On: back.
	b.ok(b.SwitchSource(ctx, b.p, "threatlabz", false))
	if l = b.publish(); len(l.Threats) != 0 || len(l.Sources) != 0 {
		t.Fatal("served while off")
	}
	b.ok(b.SwitchSource(ctx, b.p, "threatlabz", true))
	if l = b.publish(); len(l.Threats) != 1 {
		t.Fatal("gone for good")
	}
}

func TestIdsStayTheSameFromRefreshToRefresh(t *testing.T) {
	b := newBench(t)
	ctx := context.Background()
	give := func(refresh string, list ...sources.Threat) {
		t.Helper()
		tx, err := b.DB.Begin(ctx)
		b.ok(err)
		defer tx.Rollback(ctx)
		var id int64
		b.ok(tx.QueryRow(ctx, `INSERT INTO refreshes(source,state,started_by,revision) VALUES('loldrivers','live','test',$1) RETURNING id`, refresh).Scan(&id))
		b.ok(putThreats(ctx, tx, "loldrivers", "Apache-2.0", refresh, id, list))
		b.ok(tx.Commit(ctx))
	}
	ids := func() map[string]string {
		rows, err := b.DB.Query(ctx, `SELECT key,id FROM threats`)
		b.ok(err)
		defer rows.Close()
		m := map[string]string{}
		for rows.Next() {
			var k, v string
			b.ok(rows.Scan(&k, &v))
			m[k] = v
		}
		return m
	}
	driver := func(key, slug string) sources.Threat {
		return sources.Threat{Key: key, Slug: slug, Name: slug + ".sys", Kind: "driver", Level: "medium", About: "x", Matches: []sources.Match{{Type: "sha256", Value: hashOf(key)}}}
	}
	// Two drivers of one name are two threats with two ids.
	give("r1", driver("b-guid", "rtcore64"), driver("c-guid", "rtcore64"))
	first := ids()
	if first["b-guid"] != "loldrivers:rtcore64" || first["c-guid"] == first["b-guid"] || !strings.HasPrefix(first["c-guid"], "loldrivers:rtcore64-") {
		t.Fatal(first)
	}
	// Another of that name before them, one renamed, the order turned round.
	give("r2", driver("a-guid", "rtcore64"), driver("c-guid", "renamed"), driver("b-guid", "rtcore64"))
	second := ids()
	if second["b-guid"] != first["b-guid"] || second["c-guid"] != first["c-guid"] || second["a-guid"] == first["b-guid"] {
		t.Fatal(second)
	}
	// Away for a week and back again.
	give("r3", driver("a-guid", "rtcore64"))
	give("r4", driver("a-guid", "rtcore64"), driver("b-guid", "rtcore64"))
	if ids()["b-guid"] != first["b-guid"] {
		t.Fatal("came back as another")
	}
}

func TestPeopleOverruleSources(t *testing.T) {
	b := newBench(t)
	ctx := context.Background()
	files := map[string]string{"emotet/hashes.txt": lines("emotet", 0, 20), "qakbot/hashes.txt": lines("qakbot", 0, 9) + hashOf("emotet4") + ",shared\n"}
	b.web.threatlabz(t, files)
	b.ok(b.Accept(ctx, b.p, "threatlabz", b.read("waiting").ID))
	b.ok(b.WithdrawThreat(ctx, b.p, "threatlabz:emotet", "False alarm at a customer"))
	l := b.publish()
	// Withdrawn, but the file another threat also names is still that threat's.
	if l.SHA256[hashOf("emotet3")] != "" || l.SHA256[hashOf("emotet4")] != "threatlabz:qakbot" {
		t.Fatal("withdrawn threat served")
	}
	files["emotet/hashes.txt"] = lines("emotet", 0, 21)
	b.web.threatlabz(t, files)
	b.read("live")
	if l = b.publish(); l.SHA256[hashOf("emotet20")] != "" {
		t.Fatal("the source brought back what a person withdrew")
	}
	b.ok(b.PutBack(ctx, b.p, "threatlabz:emotet"))
	if l = b.publish(); l.SHA256[hashOf("emotet20")] == "" {
		t.Fatal("not back")
	}

	// Our own, of each kind.
	add := func(v OwnThreat) string {
		t.Helper()
		id, err := b.AddThreat(ctx, b.p, v)
		b.ok(err)
		return id
	}
	file := add(OwnThreat{What: "file", Name: "Invoice dropper", Level: "critical", Why: "Found at a customer", Values: strings.ToUpper(hashOf("mine")) + "\n" + hashOf("emotet3")})
	if file != "own:invoice-dropper" {
		t.Fatal(file)
	}
	driver := add(OwnThreat{What: "driver", Name: "bad.sys", Level: "medium", Why: "Reads kernel memory", Values: hashOf("drv") + "\nauthenticode:" + hashOf("drv2")})
	add(OwnThreat{What: "certificate", Name: "Stolen certificate", Level: "high", Why: "Signs the dropper", Values: "00:AB:CD:12:34", Issuer: "Example CA"})
	tool := add(OwnThreat{What: "tool", Name: "Example Remote", Level: "low", Why: "Nobody approved it", Values: "Example Remote\nexremote.exe\n*.example.com"})
	if again := add(OwnThreat{What: "file", Name: "Invoice dropper", Level: "critical", Why: "Another one", Values: hashOf("mine2")}); again == file {
		t.Fatal("two threats with one id")
	}
	l = b.publish()
	if l.SHA256[hashOf("mine")] != file || l.SHA256[hashOf("emotet3")] != file || l.Authentihash[hashOf("drv2")] != driver {
		t.Fatal("ours comes first", l.SHA256[hashOf("emotet3")])
	}
	if len(l.Certificates) != 1 || l.Certificates[0].Serial != "abcd1234" || l.Certificates[0].Issuer != "Example CA" {
		t.Fatalf("%+v", l.Certificates)
	}
	if len(l.RemoteTools) != 1 || l.RemoteTools[0].Threat != tool || fmt.Sprint(l.RemoteTools[0]) != "{"+tool+" [Example Remote] [exremote.exe] [] [*.example.com]}" {
		t.Fatalf("%+v", l.RemoteTools)
	}
	for name, v := range map[string]OwnThreat{
		"a file we know is fine": {What: "file", Name: "Installer", Level: "high", Why: "It looks odd", Values: "cc0ff0eb1dc3f5188ae6300faef32bf5beeba4bdd6e8e445a9184072096b713b"},
		"a short serial alone":   {What: "certificate", Name: "Short", Level: "high", Why: "No issuer", Values: "0c15"},
		"not a fingerprint":      {What: "file", Name: "Half", Level: "high", Why: "Half of one", Values: "abc"},
		"no reason":              {What: "file", Name: "Why", Level: "high", Values: hashOf("z")},
		"a script in the link":   {What: "file", Name: "Link", Level: "high", Why: "Bad link", Values: hashOf("z"), Reference: "javascript:alert(1)"},
	} {
		if _, err := b.AddThreat(ctx, b.p, v); err == nil {
			t.Error("accepted:", name)
		} else {
			t.Log(err)
		}
	}
	// Somebody whose access ended since the page was drawn.
	b.ok(b.SetAdmin(ctx, "operator", Admin{Subject: "other", Email: "other@example.com", Name: "Other", Role: "admin", Enabled: true}))
	b.ok(b.SetAdmin(ctx, "operator", Admin{Subject: "administrator", Email: "administrator@example.com", Name: "Gone", Role: "admin", Enabled: false}))
	if err := b.Allow(ctx, b.p, []string{hashOf("mine")}, "x", "let me in"); err != ErrDenied {
		t.Fatal(err)
	}
}

func TestLookupAndSearch(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	web := h.handler.Keeper.Transport.(*fake)
	b := &bench{Store: h.s, t: t, web: web, p: grant(t, h.s, "administrator", "admin"), pub: h.handler.Publisher}
	b.src, _ = sources.ByID("threatlabz")
	web.threatlabz(t, map[string]string{"emotet/hashes.txt": lines("emotet", 0, 30) + hashOf("shared") + ",100%_odd.exe\n"})
	b.ok(b.Accept(ctx, b.p, "threatlabz", b.read("waiting").ID))
	b.ok(b.Allow(ctx, b.p, []string{hashOf("emotet1")}, "One of them", "A customer's own program"))
	b.publish()

	key, err := h.s.AddServer(ctx, b.p, "Example Foods")
	b.ok(err)
	ask := func(method, path, key, body string, header map[string]string) (*http.Response, []byte) {
		t.Helper()
		r, _ := http.NewRequest(method, h.app.URL+path, strings.NewReader(body))
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		for k, v := range header {
			r.Header.Set(k, v)
		}
		resp, err := http.DefaultTransport.RoundTrip(r)
		b.ok(err)
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp, out
	}
	fine := "cc0ff0eb1dc3f5188ae6300faef32bf5beeba4bdd6e8e445a9184072096b713b"
	resp, out := ask("POST", "/api/v1/lookup", key, string(canonical(map[string][]string{"sha256": {strings.ToUpper(hashOf("emotet0")), hashOf("emotet1"), fine, hashOf("nobody")}})), nil)
	var got struct {
		SHA256 map[string]struct {
			Verdict string
			Threat  *threatlist.Threat
			Source  *string
		} `json:"sha256"`
	}
	if resp.StatusCode != 200 || json.Unmarshal(out, &got) != nil || len(got.SHA256) != 4 {
		t.Fatalf("%d %s", resp.StatusCode, out)
	}
	if a := got.SHA256[hashOf("emotet0")]; a.Verdict != "threat" || a.Threat == nil || a.Threat.ID != "threatlabz:emotet" || *a.Source != "threatlabz" {
		t.Errorf("%+v", a)
	}
	for hash, want := range map[string]string{hashOf("emotet1"): "allowed", fine: "known_good", hashOf("nobody"): "unknown"} {
		if a := got.SHA256[hash]; a.Verdict != want || a.Threat != nil {
			t.Errorf("%s: %+v", want, a)
		}
	}
	if !bytes.Contains(out, []byte(`"verdict":"unknown","threat":null,"source":null`)) {
		t.Error("null is part of the contract", string(out))
	}
	many := make([]string, 1001)
	for i := range many {
		many[i] = hashOf(fmt.Sprint(i))
	}
	for name, body := range map[string]string{"too many": string(canonical(map[string]any{"sha256": many})), "none": `{"sha256":[]}`, "a name": `{"sha256":["anydesk.exe"]}`, "something else": `{"sha256":["` + fine + `"],"host":"PC-1"}`, "not json": "x"} {
		if resp, _ = ask("POST", "/api/v1/lookup", key, body, nil); resp.StatusCode != 400 {
			t.Error(name, resp.StatusCode)
		}
	}
	if resp, _ = ask("POST", "/api/v1/lookup", "avf_"+randomToken(), `{"sha256":["`+fine+`"]}`, nil); resp.StatusCode != 401 {
		t.Error("a key nobody has", resp.StatusCode)
	}
	if resp, _ = ask("GET", "/api/v1/threat-list", "", "", nil); resp.StatusCode != 401 {
		t.Error("no key", resp.StatusCode)
	}

	// The list: the stored bytes, once, and then 304.
	resp, envelope := ask("GET", "/api/v1/threat-list", key, "", nil)
	tag := resp.Header.Get("ETag")
	if resp.StatusCode != 200 || len(envelope) == 0 || tag == "" {
		t.Fatal(resp.StatusCode)
	}
	if resp, out = ask("GET", "/api/v1/threat-list", key, "", map[string]string{"If-None-Match": tag}); resp.StatusCode != 304 || len(out) != 0 || resp.Header.Get("ETag") != tag {
		t.Fatal("304", resp.StatusCode, len(out))
	}
	if resp, _ = ask("GET", "/api/v1/threat-list", key, "", map[string]string{"If-None-Match": `"other", W/` + tag}); resp.StatusCode != 304 {
		t.Fatal("a list of tags", resp.StatusCode)
	}
	list, err := h.s.Servers(ctx)
	if err != nil || len(list) != 1 || list[0].Lists != 3 || list[0].Lookups != 1 || list[0].Fingerprints != 4 || list[0].Late() || *list[0].Release != 1 || list[0].Behind {
		t.Fatalf("%+v %v", list, err)
	}
	// Counts are kept, and nothing of what was asked.
	var dump string
	b.ok(h.s.DB.QueryRow(ctx, `SELECT COALESCE(string_agg(a::text,' '),'') FROM (SELECT d::text a FROM server_days d UNION ALL SELECT l::text FROM audit l) x`).Scan(&dump))
	if strings.Contains(dump, fine) || strings.Contains(dump, hashOf("nobody")) || strings.Contains(dump, key) {
		t.Fatal("what was asked, or the key, was written down")
	}
	if _, err = h.s.AddServer(ctx, b.p, "example foods"); err == nil {
		t.Fatal("two servers of one name")
	}
	// A new key: the old one ends at once, the server and its counts stay.
	name, fresh, err := h.s.RenewKey(ctx, b.p, list[0].ID)
	if err != nil || name != "Example Foods" || fresh == key || !strings.HasPrefix(fresh, "avf_") {
		t.Fatal(name, err)
	}
	if resp, _ = ask("GET", "/api/v1/threat-list", key, "", nil); resp.StatusCode != 401 {
		t.Fatal("the old key still works", resp.StatusCode)
	}
	if resp, _ = ask("GET", "/api/v1/threat-list", fresh, "", map[string]string{"If-None-Match": tag}); resp.StatusCode != 304 {
		t.Fatal("the new key", resp.StatusCode)
	}
	if again, err := h.s.Servers(ctx); err != nil || len(again) != 1 || again[0].Lists != 4 || !again[0].KeyMade.After(list[0].KeyMade) {
		t.Fatalf("%+v %v", again, err)
	}
	// The same from the machine itself, whatever the letters' case.
	made, added, err := h.s.OperatorKey(ctx, "EXAMPLE foods")
	if err != nil || added || made == fresh {
		t.Fatal(added, err)
	}
	if resp, _ = ask("GET", "/api/v1/threat-list", fresh, "", nil); resp.StatusCode != 401 {
		t.Fatal("the key before it still works", resp.StatusCode)
	}
	other, added, err := h.s.OperatorKey(ctx, "mesh.example.net")
	if err != nil || !added {
		t.Fatal(added, err)
	}
	for _, k := range []string{made, other} {
		if resp, _ = ask("GET", "/api/v1/threat-list", k, "", map[string]string{"If-None-Match": tag}); resp.StatusCode != 304 {
			t.Fatal("a key made on the machine", resp.StatusCode)
		}
	}
	if _, _, err = h.s.OperatorKey(ctx, " "); err == nil {
		t.Fatal("a server without a name")
	}
	b.ok(h.s.DB.QueryRow(ctx, `SELECT string_agg(l::text,' ') FROM audit l`).Scan(&dump))
	if strings.Contains(dump, made) || strings.Contains(dump, other) || !strings.Contains(dump, "operator") {
		t.Fatal("the activity log", dump)
	}
	key = made
	b.ok(h.s.WithdrawServer(ctx, b.p, list[0].ID))
	if resp, _ = ask("GET", "/api/v1/threat-list", key, "", nil); resp.StatusCode != 401 {
		t.Fatal("a withdrawn key still works")
	}
	if _, _, err = h.s.RenewKey(ctx, b.p, list[0].ID); err != ErrConflict {
		t.Fatal("a withdrawn server got another key", err)
	}

	for q, want := range map[string]int{"emotet": 1, "EMOTET NUMBER 3": 1, hashOf("emotet7"): 1, strings.ToUpper(hashOf("emotet7")): 1, "100%_odd": 1, "100%Xodd": 0, "%": 1, "nothing like it": 0} {
		_, n, err := h.s.Search(ctx, Filter{Q: q})
		if err != nil || n != want {
			t.Errorf("%q: %d %v", q, n, err)
		}
	}
	for name, f := range map[string]Filter{"kind": {Kind: "driver"}, "level": {Level: "low"}, "source": {Source: "eset"}, "withdrawn": {State: "withdrawn"}} {
		if _, n, err := h.s.Search(ctx, f); err != nil || n != 0 {
			t.Error(name, n, err)
		}
	}
}

func TestTheSameListIsSignedAgainEveryDay(t *testing.T) {
	b := newBench(t)
	ctx := context.Background()
	b.web.threatlabz(t, map[string]string{"emotet/hashes.txt": lines("emotet", 0, 20)})
	b.ok(b.Accept(ctx, b.p, "threatlabz", b.read("waiting").ID))
	first := b.publish()
	tag := func() (v string, issued, expires time.Time) {
		b.ok(b.DB.QueryRow(ctx, `SELECT etag,issued_at,expires_at FROM threat_list_signatures`).Scan(&v, &issued, &expires))
		return
	}
	one, issued, expires := tag()
	if expires.Sub(issued) != 30*24*time.Hour {
		t.Fatal(expires.Sub(issued))
	}
	b.ok(b.Renew(ctx, b.pub))
	if same, _, _ := tag(); same != one {
		t.Fatal("signed again within the day")
	}
	asOwner(t, b.Store, `UPDATE threat_list_signatures SET issued_at=issued_at-interval '25 hours'`)
	b.ok(b.Renew(ctx, b.pub))
	if two, _, _ := tag(); two == one {
		// The same second can sign the same bytes; the row is what counts.
		_, at, _ := tag()
		if time.Since(at) > time.Minute {
			t.Fatal("not signed again")
		}
	}
	if again := b.list(); again.Release != first.Release || again.BuiltAt != first.BuiltAt {
		t.Fatal("a new number for the same content")
	}

	// Paused: changes wait, and the list that is out is still signed.
	b.ok(b.Pause(ctx, b.p, true))
	b.ok(b.WithdrawThreat(ctx, b.p, "threatlabz:emotet", "Not now"))
	if l := b.publish(); l.Release != 1 || len(l.Threats) != 1 {
		t.Fatal("published while paused")
	}
	asOwner(t, b.Store, `UPDATE threat_list_signatures SET issued_at=issued_at-interval '25 hours'`)
	b.ok(b.Renew(ctx, b.pub))
	if _, at, _ := tag(); time.Since(at) > time.Minute {
		t.Fatal("a paused list was left to run out")
	}
	b.ok(b.Pause(ctx, b.p, false))
	if l := b.publish(); l.Release != 2 || len(l.Threats) != 0 {
		t.Fatal("resumed", l.Release)
	}
	// Restored from an older backup: the same content goes out past what
	// customers have seen, once.
	b.ok(b.SkipTo(ctx, 40))
	if l := b.publish(); l.Release != 40 {
		t.Fatal("skipped", l.Release)
	}
	if l := b.publish(); l.Release != 40 {
		t.Fatal("skipped twice", l.Release)
	}
}

func TestTheSpareKeyTakesOver(t *testing.T) {
	b := newBench(t)
	ctx := context.Background()
	b.web.threatlabz(t, map[string]string{"emotet/hashes.txt": lines("emotet", 0, 20)})
	b.ok(b.Accept(ctx, b.p, "threatlabz", b.read("waiting").ID))
	b.publish()
	dir := t.TempDir()
	spare, err := GenerateFeedKey(dir + "/spare.pem")
	b.ok(err)
	if _, err = b.Rotate(ctx, b.pub); err == nil {
		t.Fatal("rotated to nothing")
	}
	if _, err = b.PinNext(ctx, b.pub.public()); err == nil {
		t.Fatal("the key in use is no spare")
	}
	k, err := b.PinNext(ctx, spare)
	b.ok(err)
	if _, err = b.PinNext(ctx, bytes.Repeat([]byte{7}, 32)); err == nil {
		t.Fatal("a second spare over the first")
	}
	// What a client built today carries.
	carried := k.Trust(release.ThreatStream, 1)
	if len(carried.Keys) != 2 || carried.Validate() != nil || carried.Keys[0].Epoch != 1 || carried.Keys[1].Epoch != 2 {
		t.Fatalf("%+v", carried)
	}
	verify := func(high *release.HighWater) (*release.Candidate, error) {
		var envelope []byte
		b.ok(b.DB.QueryRow(ctx, `SELECT envelope FROM threat_list_signatures ORDER BY release DESC,key_epoch DESC LIMIT 1`).Scan(&envelope))
		return release.Verify(envelope, carried, high, time.Now(), time.Time{}, true, release.Version{})
	}
	before, err := verify(nil)
	b.ok(err)

	// A thief's key in the configuration does not rotate anything.
	cfg := b.pub.config
	if _, err = GenerateFeedKey(dir + "/other.pem"); err != nil {
		t.Fatal(err)
	}
	cfg.KeyPath, cfg.KeyEpoch = dir+"/other.pem", 2
	other, err := LoadPublisher(cfg)
	b.ok(err)
	if _, err = b.Rotate(ctx, other); err == nil {
		t.Fatal("rotated to an unpinned key")
	}
	cfg.KeyPath = dir + "/spare.pem"
	next, err := LoadPublisher(cfg)
	b.ok(err)
	if err = b.CheckPublisher(ctx, next); err == nil {
		t.Fatal("the spare signs before its day")
	}
	_, err = b.Rotate(ctx, next)
	b.ok(err)
	b.ok(b.Renew(ctx, next))
	high := before.HighWater()
	after, err := verify(&high)
	if err != nil || after.Manifest().KeyEpoch != 2 || after.Manifest().Release != 1 {
		t.Fatal("a client that carries both keys", err)
	}
	// The old key is out: here at once, at a client once it met the new one.
	if err = b.CheckPublisher(ctx, b.pub); err == nil {
		t.Fatal("the old key still signs")
	}
	if err = b.Renew(ctx, b.pub); err == nil {
		t.Fatal("the old key signed")
	}
	// And the next spare can be pinned.
	third, err := GenerateFeedKey(dir + "/third.pem")
	b.ok(err)
	if k, err = b.PinNext(ctx, third); err != nil || k.Epoch != 2 || k.NextEpoch != 3 {
		t.Fatal(k, err)
	}
}

// seam is NSRL's place, with a fake behind it.
type seam struct {
	hash  [32]byte
	asked int
}

func (s *seam) Has(h [32]byte) (string, bool, error) { s.asked++; return "nsrl", h == s.hash, nil }

func TestTheKnownGoodSeam(t *testing.T) {
	b := newBench(t)
	ctx := context.Background()
	raw, _ := hex.DecodeString(hashOf("emotet5"))
	nsrl := &seam{hash: [32]byte(raw)}
	b.web.threatlabz(t, map[string]string{"emotet/hashes.txt": lines("emotet", 0, 20)})
	b.ok(b.Accept(ctx, b.p, "threatlabz", b.read("waiting").ID))
	if l := b.publish(); l.SHA256[hashOf("emotet5")] == "" {
		t.Fatal("not served")
	}
	b.MoreGood = nsrl
	if l := b.publish(); l.SHA256[hashOf("emotet5")] != "" || nsrl.asked == 0 || len(l.SHA256) != 19 {
		t.Fatal("a file NSRL knows is served")
	}
	// A driver has two names. Known by the one, it is known by the other.
	tx, err := b.DB.Begin(ctx)
	b.ok(err)
	var id int64
	b.ok(tx.QueryRow(ctx, `INSERT INTO refreshes(source,state,started_by) VALUES('loldrivers','live','test') RETURNING id`).Scan(&id))
	b.ok(putThreats(ctx, tx, "loldrivers", "Apache-2.0", "r", id, []sources.Threat{{Key: "k", Slug: "fine", Name: "fine.sys", Kind: "driver", Level: "medium", About: "x", Matches: []sources.Match{
		{Type: "sha256", Value: hashOf("emotet5")}, {Type: "authentihash", Value: hashOf("signed"), Files: hashOf("other") + " " + hashOf("emotet5")}, {Type: "authentihash", Value: hashOf("signed2"), Files: hashOf("other")}}}}))
	b.ok(tx.Commit(ctx))
	if l := b.publish(); l.Authentihash[hashOf("signed")] != "" || l.Authentihash[hashOf("signed2")] == "" {
		t.Fatal("a known good driver is still found by its Authenticode fingerprint")
	}
	b.ok(b.Allow(ctx, b.p, []string{hashOf("other")}, "other.sys", "A customer needs it"))
	if l := b.publish(); l.Authentihash[hashOf("signed2")] != "" {
		t.Fatal("an allowed driver is still found by its Authenticode fingerprint")
	}
	if a, err := b.Lookup(ctx, []string{hashOf("emotet5")}); err != nil || a[hashOf("emotet5")].Verdict != "known_good" || *a[hashOf("emotet5")].Source != "nsrl" {
		t.Fatal(a, err)
	}
}

func TestTheKeeperReadsWhatIsDue(t *testing.T) {
	b := newBench(t)
	ctx := context.Background()
	b.web.threatlabz(t, map[string]string{"emotet/hashes.txt": lines("emotet", 0, 20)})
	_, err := b.DB.Exec(ctx, `UPDATE sources SET next_at='infinity' WHERE id<>'threatlabz'`)
	b.ok(err)
	k := &Keeper{Store: b.Store, Publisher: b.pub, Transport: b.web}
	b.ok(k.Once(ctx))
	b.ok(k.Once(ctx))
	list, err := b.refreshes(ctx, "ORDER BY r.id")
	if err != nil || len(list) != 1 || list[0].State != "waiting" || list[0].By != "keeper" {
		t.Fatalf("%+v %v", list, err)
	}
	b.ok(b.Accept(ctx, b.p, "threatlabz", list[0].ID))
	b.web.threatlabz(t, map[string]string{"emotet/hashes.txt": lines("emotet", 0, 22)})
	b.ok(b.RefreshSoon(ctx, b.p, "threatlabz"))
	b.ok(k.Once(ctx))
	// Live and published, and nobody pressed anything.
	if l := b.list(); len(l.SHA256) != 22 {
		t.Fatal(len(l.SHA256))
	}
	// Stopped half way: the page must not say "refreshing" for ever.
	_, err = b.DB.Exec(ctx, `INSERT INTO refreshes(source,state,started_by) VALUES('threatlabz','running','keeper')`)
	b.ok(err)
	b.ok(b.Recover(ctx))
	states, err := b.SourceStates(ctx)
	b.ok(err)
	for _, v := range states {
		if v.ID == "threatlabz" && v.State() != "failed" {
			t.Fatal(v.State())
		}
	}
}

// Anybody can open /auth/start; a thousand visits used to lock everybody out.
func TestSignInCannotBeCrowdedOut(t *testing.T) {
	h := newHarness(t)
	grant(t, h.s, "administrator", "admin")
	for i := 0; i < 1100; i++ {
		resp, err := http.DefaultTransport.RoundTrip(mustRequest(h.app.URL + "/auth/start"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 303 {
			t.Fatal("visit", i, resp.StatusCode)
		}
	}
	h.login(t)
	var tables int
	if err := h.s.DB.QueryRow(context.Background(), `SELECT count(*) FROM information_schema.tables WHERE table_name='auth_flows' AND table_schema=current_schema()`).Scan(&tables); err != nil || tables != 0 {
		t.Fatal("a table to fill", tables, err)
	}
	// Nobody can make a flow of their own, or keep one for later.
	for _, bad := range []string{"", "x", h.a.seal(flow{State: "s", Until: time.Now().Add(-time.Second).Unix()}), h.a.seal(flow{State: "s", Until: time.Now().Add(time.Hour).Unix()})[:40]} {
		if _, err := h.a.open(bad); err == nil {
			t.Fatal("opened", bad)
		}
	}
	sealed := []byte(h.a.seal(flow{State: "s", Until: time.Now().Add(time.Hour).Unix()}))
	sealed[30] ^= 1
	if _, err := h.a.open(string(sealed)); err == nil {
		t.Fatal("opened a changed one")
	}
}
func mustRequest(u string) *http.Request { r, _ := http.NewRequest("GET", u, nil); return r }

// A form that needs the second factor comes back to the page it was sent from,
// with everything in it.
func TestStepUpLosesNothing(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	grant(t, h.s, "administrator", "admin")
	grant(t, h.s, "reviewer", "reviewer")
	h.login(t)
	if _, err := h.s.DB.Exec(ctx, `UPDATE sessions SET auth_time=now()-interval '11 minutes'`); err != nil {
		t.Fatal(err)
	}
	post := func(action string, v url.Values) *http.Response {
		t.Helper()
		v.Set("csrf", h.principal(t).CSRF)
		r, _ := http.NewRequest("POST", h.app.URL+"/actions/"+action, strings.NewReader(v.Encode()))
		r.Header.Set("Origin", h.app.URL)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := h.client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	form := url.Values{"from": {"/threats"}, "dialog": {"threat-add"}, "what": {"file"}, "name": {"Invoice <dropper>"}, "level": {"high"}, "why": {"Found at a customer"}, "values": {hashOf("mine")}}
	resp := post("threat-add", form)
	to := resp.Header.Get("Location")
	resp.Body.Close()
	draft := regexp.MustCompile(`^/auth/start\?fresh=1&draft=([\w-]{43})$`).FindStringSubmatch(to)
	if resp.StatusCode != 303 || draft == nil {
		t.Fatal(resp.StatusCode, to)
	}
	var n int
	if h.s.DB.QueryRow(ctx, `SELECT count(*) FROM threats`).Scan(&n); n != 0 {
		t.Fatal("done without the second factor")
	}
	// To the Auth Center and back.
	resp, err := h.client.Get(h.app.URL + to)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	q, _ := url.Parse(resp.Header.Get("Location"))
	if q.Query().Get("prompt") != "login" || strings.Contains(q.String(), draft[1]) {
		t.Fatal(q)
	}
	base, _ := url.Parse(h.app.URL)
	for _, c := range h.client.Jar.Cookies(base) {
		if c.Name == h.a.cookieName("flow") {
			f, _ := h.a.open(c.Value)
			h.m.mu.Lock()
			h.m.expectedVerifier, h.m.nonce = f.Verifier, f.Nonce
			h.m.mu.Unlock()
		}
	}
	resp, err = h.client.Get(h.app.URL + "/auth/callback?code=code&state=" + url.QueryEscape(q.Query().Get("state")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	back := resp.Header.Get("Location")
	if back != "/threats?draft="+draft[1] {
		t.Fatal(back)
	}
	resp, err = h.client.Get(h.app.URL + back)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := regexp.MustCompile(`(?s)<script type="application/json" id="draft">(.*?)</script>`).FindSubmatch(page)
	var got struct {
		Dialog string
		Form   url.Values
	}
	if m == nil || json.Unmarshal(m[1], &got) != nil || got.Dialog != "threat-add" || got.Form.Get("values") != hashOf("mine") || got.Form.Get("name") != "Invoice <dropper>" || got.Form.Get("csrf") != "" {
		t.Fatalf("%s", m)
	}
	if bytes.Contains(page, []byte("Invoice <dropper>")) {
		t.Fatal("unescaped")
	}
	// Now it goes through.
	resp = post("threat-add", form)
	resp.Body.Close()
	if to = resp.Header.Get("Location"); to != "/threats/own:invoice-dropper?done=added" {
		t.Fatal(to)
	}
	// What is wrong comes back with the reason, and the form.
	form.Set("values", "half")
	resp = post("threat-add", form)
	resp.Body.Close()
	resp, err = h.client.Get(h.app.URL + resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	page, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Contains(page, []byte("A fingerprint is 64 hexadecimal digits: half.")) {
		t.Fatal("no reason")
	}
	// Nobody is sent off this site, and nobody reads another's draft.
	form.Set("from", "//evil.test/")
	resp = post("threat-add", form)
	resp.Body.Close()
	if to = resp.Header.Get("Location"); !strings.HasPrefix(to, "/?draft=") {
		t.Fatal(to)
	}
	if _, err = h.s.Draft(ctx, "reviewer", strings.TrimPrefix(to, "/?draft=")); err == nil {
		t.Fatal("read somebody else's form")
	}
	// Threats only means threats only.
	if _, err = h.s.DB.Exec(ctx, `UPDATE admins SET role='reviewer' WHERE subject='administrator'`); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"server-add", "server-key", "server-withdraw", "admin-add", "admin-change", "admin-sync"} {
		resp = post(action, url.Values{"name": {"x"}})
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Error(action, resp.StatusCode)
		}
	}
}

// An admin is added by address; the Auth Center says who that is.
func TestAddingAnAdminByEmail(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := grant(t, h.s, "administrator", "admin")
	h.m.ids["sam@example.com"] = "01JSAM"
	if err := h.a.AddAdmin(ctx, p.Subject, " Sam@Example.com ", "Sam Example", "reviewer"); err != nil {
		t.Fatal(err)
	}
	list, err := h.s.Admins(ctx)
	if err != nil || len(list) != 2 {
		t.Fatal(err, list)
	}
	found := false
	for _, a := range list {
		found = found || a.Subject == "01JSAM" && a.Email == "sam@example.com" && a.Role == "reviewer" && a.Enabled
	}
	if !found || h.s.AccessStatus(ctx) != "synced" || h.m.people["sam@example.com"] != "01JSAM" {
		t.Fatalf("%+v %s", list, h.s.AccessStatus(ctx))
	}
	if err = h.a.ChangeAdmin(ctx, p.Subject, "01JSAM", "admin", false); err != nil {
		t.Fatal(err)
	}
	if _, still := h.m.people["sam@example.com"]; still {
		t.Fatal("still on the Auth Center's list")
	}
	if err = h.a.AddAdmin(ctx, p.Subject, "not an address", "X", "admin"); err == nil {
		t.Fatal("accepted")
	}
}
