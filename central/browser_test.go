package central

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Ceratine-Labs/ceratine-av-server/sources"
)

// TestBrowser signs in with a real browser against the mock Auth Center and
// presses every button. It runs when CERATINE_AV_BROWSER_SCRIPT names
// scripts/browser.mjs. With CERATINE_REAL_SOURCES set, the sources are read from
// the internet; without it, from a small stand-in.
func TestBrowser(t *testing.T) {
	script := os.Getenv("CERATINE_AV_BROWSER_SCRIPT")
	if script == "" {
		t.Skip("set CERATINE_AV_BROWSER_SCRIPT to run the browser")
	}
	h := newHarness(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(h.s.SetAdmin(ctx, "operator", Admin{Subject: "administrator", Email: "alex@example.com", Name: "Alex Example", Role: "admin", Enabled: true}))
	h.m.ids["sam@example.com"] = "01JSAMEXAMPLE"
	h.m.browse()

	real := os.Getenv("CERATINE_REAL_SOURCES") != ""
	keeper := h.handler.Keeper
	if real {
		keeper.Transport = nil
	} else {
		keeper.Transport.(*fake).threatlabz(t, map[string]string{"emotet/hashes.txt": lines("emotet", 0, 20)})
	}
	start := time.Now()
	must(keeper.Once(ctx))
	t.Log("first import in", time.Since(start).Round(time.Second))
	run, stop := context.WithCancel(ctx)
	finished := make(chan struct{})
	go func() { defer close(finished); keeper.Run(run) }()
	defer func() { stop(); <-finished }()

	// Something for the customers' side to have happened, once there is a list.
	visits := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/age":
			// Eleven minutes pass, so the next button asks for the second factor.
			_, err := h.s.DB.Exec(ctx, `UPDATE sessions SET auth_time=auth_time-interval '11 minutes'`)
			if err != nil {
				http.Error(w, err.Error(), 500)
			}
		case "/second":
			// The same source a week later, with less and more in it: something to
			// undo. Real sources do not change on command, so this one is played.
			src, _ := sources.ByID("threatlabz")
			web := fakeSources(t)
			web.threatlabz(t, map[string]string{"emotet/hashes.txt": lines("emotet", 0, 160), "qakbot/hashes.txt": lines("qakbot", 0, 60)})
			if _, state, err := h.s.Refresh(ctx, src, web, "keeper"); err != nil {
				http.Error(w, err.Error(), 500)
			} else {
				w.Write([]byte(state))
			}
		}
	}))
	defer visits.Close()

	cmd := exec.Command("node", script)
	cmd.Stdin = strings.NewReader(string(canonical(map[string]any{"url": h.app.URL, "issuer": h.m.server.URL, "helper": visits.URL, "real": real})))
	out, err := cmd.CombinedOutput()
	t.Log("\n" + string(out))
	if err != nil {
		t.Fatal("browser:", err)
	}
	if real {
		report(t, h.s)
	}
}

// browse adds the two pages a browser needs: signing in, which sends it straight
// back as the real one does after its own steps, and signing out.
func (m *mockCenter) browse() {
	inner := m.server.Config.Handler
	m.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/authorize" {
			inner.ServeHTTP(w, r)
			return
		}
		q := r.URL.Query()
		m.mu.Lock()
		m.challenge, m.nonce = q.Get("code_challenge"), q.Get("nonce")
		m.mu.Unlock()
		back := q.Get("redirect_uri") + "?code=code&state=" + url.QueryEscape(q.Get("state")) + "&iss=" + url.QueryEscape(m.server.URL)
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<!doctype html><title>Auth Center</title><h1>Auth Center</h1><a id="go" href="` + strings.ReplaceAll(back, "&", "&amp;") + `">Confirm</a>`))
	})
}

// report prints what a real import left in the database.
func report(t *testing.T, s *Store) {
	ctx := context.Background()
	rows, err := s.DB.Query(ctx, `SELECT t.source,t.kind,e.type,count(*),count(DISTINCT e.value),count(*) FILTER (WHERE e.good<>''),count(*) FILTER (WHERE e.held<>'') FROM entries e JOIN threats t ON t.id=e.threat WHERE e.withdrawn_at IS NULL GROUP BY 1,2,3 ORDER BY 1,3`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var source, kind, sort string
		var all, distinct, good, held int
		if err = rows.Scan(&source, &kind, &sort, &all, &distinct, &good, &held); err != nil {
			t.Fatal(err)
		}
		t.Logf("%-14s %-12s %-13s %6d entries %6d distinct %4d known good %4d held", source, kind, sort, all, distinct, good, held)
	}
}
