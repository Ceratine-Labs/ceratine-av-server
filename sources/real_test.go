package sources

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestRealSources reads the sources as they are today. It needs the internet, so
// it runs only when asked: CERATINE_REAL_SOURCES=all, or names with commas. With
// CERATINE_REAL_OUT set it leaves what it read there as JSON.
func TestRealSources(t *testing.T) {
	want := os.Getenv("CERATINE_REAL_SOURCES")
	if want == "" {
		t.Skip("set CERATINE_REAL_SOURCES to read the real sources")
	}
	for _, s := range All {
		if want != "all" && !strings.Contains(","+want+",", ","+s.ID+",") {
			continue
		}
		t.Run(s.ID, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			start := time.Now()
			h, err := s.Read(ctx, NewFetcher(nil))
			if err != nil {
				t.Fatal(err)
			}
			if !SameLicence(h.Licence, s.LicenceText()) {
				t.Error("the licence is not the one we accepted")
			}
			byType, held, values := map[string]int{}, 0, map[string]bool{}
			for _, x := range h.Threats {
				for _, m := range x.Matches {
					byType[m.Type]++
					if m.Type == SHA256 {
						values[m.Value] = true
					}
					if m.Held != "" {
						held++
					}
				}
			}
			var left []string
			for k, n := range h.LeftOut {
				left = append(left, fmt.Sprintf("%s: %d", k, n))
			}
			sort.Strings(left)
			t.Logf("%s in %s: revision %.12s, %d bytes, %d threats, %v, %d distinct SHA-256, %d held, %d known good; left out: %s", s.Name, time.Since(start).Round(time.Millisecond), h.Revision, h.Bytes, len(h.Threats), byType, len(values), held, len(h.Good)/32, strings.Join(left, "; "))
			if out := os.Getenv("CERATINE_REAL_OUT"); out != "" {
				b, _ := json.MarshalIndent(h.Threats, "", " ")
				if err := os.WriteFile(out+"/"+s.ID+".json", bytes.TrimSpace(b), 0600); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
