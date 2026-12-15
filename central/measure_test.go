package central

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"runtime"
	"sort"
	"testing"
	"time"
)

// TestMeasure reads the real sources into a private PostgreSQL, accepts them all
// and measures: what each source gave, the list's size, how long a refresh, a
// release, a fetch and a lookup take. Over the internet, so only when asked:
// CERATINE_REAL_SOURCES=1. The figures in VALIDATION.md come from here.
func TestMeasure(t *testing.T) {
	if os.Getenv("CERATINE_REAL_SOURCES") == "" {
		t.Skip("set CERATINE_REAL_SOURCES to measure with the real sources")
	}
	h := newHarness(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	p := grant(t, h.s, "administrator", "admin")
	h.handler.Keeper.Transport = nil
	took := func(what string, do func()) {
		start := time.Now()
		do()
		t.Logf("%-38s %v", what, time.Since(start).Round(time.Millisecond))
	}
	took("read ten sources", func() { must(h.handler.Keeper.Once(ctx)) })
	took("accept them all", func() { must(h.s.AcceptAll(ctx, p)) })
	took("compose, number and sign the list", func() { must(h.s.Publish(ctx, h.handler.Publisher, "First import")) })
	took("the same again: nothing new", func() { must(h.s.Publish(ctx, h.handler.Publisher, "Nothing")) })
	report(t, h.s)
	states, err := h.s.SourceStates(ctx)
	must(err)
	for _, v := range states {
		t.Logf("%-14s %7d entries, %4d threats, %9d bytes read, left out %v", v.ID, v.Entries, v.Threats, v.Live.Bytes, v.Live.LeftOut)
	}
	l, err := h.s.List(ctx)
	must(err)
	key, err := h.s.AddCustomer(ctx, p, "Example Foods")
	must(err)
	ask := func(method, path string, body []byte) (int, http.Header, time.Duration) {
		r, _ := http.NewRequest(method, h.app.URL+path, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+key)
		start := time.Now()
		resp, err := http.DefaultTransport.RoundTrip(r)
		must(err)
		n, err := io.Copy(io.Discard, resp.Body)
		must(err)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatal(path, resp.StatusCode)
		}
		return int(n), resp.Header, time.Since(start)
	}
	size, _, fetch := ask("GET", "/api/v1/threat-list", nil)
	t.Logf("release %d: %+v", l.Release, l.Counts)
	t.Logf("the list: %d bytes unpacked, %d packed, %d as the envelope; fetched in %v", l.Unpacked, l.Packed, size, fetch)

	var known []string
	rows, err := h.s.DB.Query(ctx, `SELECT DISTINCT value FROM entries WHERE type='sha256' ORDER BY value LIMIT 500`)
	must(err)
	for rows.Next() {
		var v string
		must(rows.Scan(&v))
		known = append(known, v)
	}
	must(rows.Err())
	for len(known) < 1000 {
		known = append(known, digest([]byte(randomToken())))
	}
	for _, n := range []int{1, 100, 1000} {
		var times []time.Duration
		body := canonical(map[string][]string{"sha256": known[:n]})
		for i := 0; i < 50; i++ {
			_, _, d := ask("POST", "/api/v1/lookup", body)
			times = append(times, d)
		}
		sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
		t.Logf("lookup of %4d fingerprints: half under %v, the slowest of 50 %v", n, times[25].Round(10*time.Microsecond), times[49].Round(10*time.Microsecond))
	}
	for _, q := range []string{"anydesk", known[0]} {
		took("search for "+q[:7], func() { _, _, err := h.s.Search(ctx, Filter{Q: q}); must(err) })
	}
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	t.Logf("memory in use after all that: %d MB", m.HeapAlloc>>20)
}
