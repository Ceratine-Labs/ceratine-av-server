package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "semantics-v1", "rules", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func compileTest(t *testing.T, raw []byte) *Program {
	t.Helper()
	p, err := Compile(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func changed(t *testing.T, name string, fn func(map[string]any)) []byte {
	t.Helper()
	var document map[string]any
	if err := json.Unmarshal(fixture(t, name), &document); err != nil {
		t.Fatal(err)
	}
	fn(document)
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func firstRule(d map[string]any) map[string]any { return d["rules"].([]any)[0].(map[string]any) }
func firstToken(d map[string]any) map[string]any {
	return firstRule(d)["patterns"].([]any)[0].(map[string]any)["tokens"].([]any)[0].(map[string]any)
}

func TestCanonicalAcceptance(t *testing.T) {
	raw, err := os.ReadFile("testdata/semantics-v1/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Cases []struct {
			ID       string `json:"id"`
			Rules    string `json:"rules"`
			Hex      string `json:"input_hex"`
			Hash     string `json:"sha256"`
			Expected struct {
				RuleValues map[string]Truth `json:"rule_values"`
				Matches    []string         `json:"matches"`
				Outcome    string           `json:"outcome"`
			} `json:"expected"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Cases) != 38 {
		t.Fatalf("fixture baseline changed: %d", len(manifest.Cases))
	}
	for _, tc := range manifest.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			rules, err := os.ReadFile(filepath.Join("testdata/semantics-v1", tc.Rules))
			if err != nil {
				t.Fatal(err)
			}
			data, err := hex.DecodeString(tc.Hex)
			if err != nil {
				t.Fatal(err)
			}
			result := compileTest(t, rules).Evaluate(context.Background(), data, Limits{})
			if result.SHA256 != tc.Hash || result.Outcome != tc.Expected.Outcome || !reflect.DeepEqual(result.Matches, tc.Expected.Matches) || !reflect.DeepEqual(result.RuleValues, tc.Expected.RuleValues) {
				t.Fatalf("got %+v; expected %+v hash %s", result, tc.Expected, tc.Hash)
			}
		})
	}
}

func TestPinnedFixtureIntegrity(t *testing.T) {
	raw, err := os.ReadFile("testdata/semantics-v1/ORIGIN.json")
	if err != nil {
		t.Fatal(err)
	}
	var origin struct {
		Files map[string]string `json:"files"`
	}
	if err := json.Unmarshal(raw, &origin); err != nil {
		t.Fatal(err)
	}
	for path, want := range origin.Files {
		data, err := os.ReadFile(filepath.Join("testdata/semantics-v1", path))
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprintf("%x", sha256.Sum256(data)) != want {
			t.Fatalf("fixture changed without reviewing baseline: %s", path)
		}
	}
}

func TestStrictRules(t *testing.T) {
	for name, raw := range map[string][]byte{
		"duplicate": []byte(`{"format":1,"format":2}`), "escaped duplicate": []byte(`{"a":1,"\u0061":2}`),
		"float": []byte(`{"a":1.0}`), "exponent": []byte(`{"a":1e2}`), "negative zero": []byte(`{"a":-0}`),
		"unsafe": []byte(`{"a":9007199254740992}`), "lone surrogate": []byte(`{"a":"\ud800"}`),
		"lone low": []byte(`{"a":"\udc00"}`), "invalid pair": []byte(`{"a":"\ud800\u0041"}`),
		"BOM": append([]byte{239, 187, 191}, fixture(t, "exact")...), "invalid UTF8": []byte{'{', '"', 'x', '"', ':', '"', 255, '"', '}'},
		"extra JSON": append(fixture(t, "exact"), []byte(`{}`)...), "depth": []byte(strings.Repeat("[", 65) + "0" + strings.Repeat("]", 65)),
		"oversize": []byte(strings.Repeat(" ", MaxRulesBytes+1)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Compile(context.Background(), raw); err == nil {
				t.Fatal("accepted invalid JSON")
			}
		})
	}
	for _, tc := range []struct {
		name, fixture string
		mutate        func(map[string]any)
	}{
		{"unknown field", "exact", func(d map[string]any) { d["shell"] = "no" }},
		{"unknown opcode", "exact", func(d map[string]any) { firstRule(d)["condition"].(map[string]any)["op"] = "execute" }},
		{"missing condition", "exact", func(d map[string]any) { delete(firstRule(d), "condition") }},
		{"identifier LF", "exact", func(d map[string]any) { firstRule(d)["id"] = "Exact\n" }},
		{"mask LF", "exact", func(d map[string]any) { firstToken(d)["mask"] = "ffffffffffffffff\n" }},
		{"hex LF", "exact", func(d map[string]any) { firstToken(d)["value"] = "4345524154494e45\n" }},
		{"mask value", "masks", func(d map[string]any) { firstToken(d)["value"] = "41a00005" }},
		{"mask length", "masks", func(d map[string]any) { firstToken(d)["mask"] = "ff" }},
		{"unconstrained", "exact", func(d map[string]any) { firstToken(d)["value"] = "00"; firstToken(d)["mask"] = "00" }},
		{"missing pattern", "exact", func(d map[string]any) { firstRule(d)["condition"].(map[string]any)["id"] = "missing" }},
		{"threshold duplicate", "threshold", func(d map[string]any) { firstRule(d)["condition"].(map[string]any)["patterns"] = []string{"a", "a"} }},
		{"uint overflow", "private", func(d map[string]any) { firstRule(d)["condition"].(map[string]any)["value"] = 65536 }},
		{"cycle", "private", func(d map[string]any) { firstRule(d)["condition"] = map[string]any{"op": "ref", "rule": "Header"} }},
		{"public reference", "private", func(d map[string]any) { firstRule(d)["condition"] = map[string]any{"op": "ref", "rule": "Public"} }},
		{"derived provenance", "exact", func(d map[string]any) { d["provenance"].([]any)[0].(map[string]any)["kind"] = "derived" }},
		{"unknown source", "exact", func(d map[string]any) { firstRule(d)["sources"] = []string{"missing"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Compile(context.Background(), changed(t, tc.fixture, tc.mutate)); err == nil {
				t.Fatal("accepted invalid document")
			}
		})
	}
	if _, err := strictJSON([]byte(`{"a":"\ud83d\udd12"}`)); err != nil {
		t.Fatal("valid surrogate pair rejected", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Compile(ctx, fixture(t, "exact")); err == nil {
		t.Fatal("cancelled compile succeeded")
	}
}

func TestGraphDepthAndMemoization(t *testing.T) {
	for _, count := range []int{32, 33} {
		raw := changed(t, "exact", func(d map[string]any) {
			rules := []any{}
			for i := 0; i < count; i++ {
				condition := map[string]any{"op": "uint_eq", "width": 16, "offset": 0, "value": 0}
				if i+1 < count {
					args := []any{}
					for range 8 {
						args = append(args, map[string]any{"op": "ref", "rule": fmt.Sprintf("r%d", i+1)})
					}
					condition = map[string]any{"op": "all", "args": args}
				}
				kind := "private"
				if i == 0 {
					kind = "detection"
				}
				rules = append(rules, map[string]any{"id": fmt.Sprintf("r%d", i), "kind": kind, "sources": []string{"fixture_source"}, "patterns": []any{}, "condition": condition})
			}
			d["rules"] = rules
		})
		p, err := Compile(context.Background(), raw)
		if count == 33 {
			if err == nil {
				t.Fatal("depth33 accepted")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if result := p.Evaluate(context.Background(), []byte{0, 0}, Limits{}); result.Outcome != "complete_matches" {
			t.Fatal(result)
		}
	}
}

func TestBoundsAndRetainedEvidence(t *testing.T) {
	p := compileTest(t, fixture(t, "exact"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, result := range map[string]Result{
		"cancel": p.Evaluate(ctx, []byte("CERATINE"), Limits{}),
		"work":   p.Evaluate(context.Background(), []byte("CERATINE"), Limits{Work: 1}),
		"time":   p.Evaluate(context.Background(), []byte("CERATINE"), Limits{Timeout: time.Nanosecond}),
		"size":   p.Evaluate(context.Background(), make([]byte, MaxFileBytes+1), Limits{}),
	} {
		if result.Outcome != "incomplete" || len(result.Errors) == 0 {
			t.Fatalf("%s: %+v", name, result)
		}
	}
	raw := changed(t, "exact", func(d map[string]any) {
		r := firstRule(d)
		r["id"] = "A"
		r["condition"] = map[string]any{"op": "sha256_eq", "value": fmt.Sprintf("%x", sha256.Sum256([]byte("CERATINE")))}
		r["patterns"] = []any{}
		var other map[string]any
		_ = json.Unmarshal(fixture(t, "exact"), &other)
		second := firstRule(other)
		second["id"] = "B"
		d["rules"] = []any{r, second}
	})
	result := compileTest(t, raw).Evaluate(context.Background(), []byte("CERATINE"), Limits{Work: 10})
	if result.Outcome != "incomplete" || !reflect.DeepEqual(result.Matches, []string{"A"}) || result.Work > 10 {
		t.Fatal(result)
	}
	raw = changed(t, "hash", func(d map[string]any) {
		r := firstRule(d)
		r["id"] = "A"
		clone := map[string]any{}
		for k, v := range r {
			clone[k] = v
		}
		clone["id"] = "B"
		d["rules"] = []any{r, clone}
	})
	result = compileTest(t, raw).Evaluate(context.Background(), nil, Limits{Matches: 1})
	if result.Outcome != "incomplete" || !reflect.DeepEqual(result.Matches, []string{"A"}) {
		t.Fatal(result)
	}
}

func TestFiniteGapAgainstSmallOracle(t *testing.T) {
	// The test oracle enumerates finite gap lengths only on tiny benign inputs.
	// Production matching uses deduplicated states and a shared work budget.
	for lo := 0; lo <= 2; lo++ {
		for hi := lo; hi <= 3; hi++ {
			raw := changed(t, "gaps", func(d map[string]any) {
				tokens := firstRule(d)["patterns"].([]any)[0].(map[string]any)["tokens"].([]any)
				tokens[1].(map[string]any)["min"] = lo
				tokens[1].(map[string]any)["max"] = hi
			})
			p := compileTest(t, raw)
			for length := 0; length <= 7; length++ {
				for bits := 0; bits < 1<<length; bits++ {
					data := make([]byte, length)
					for i := range data {
						data[i] = 0xab
						if bits&(1<<i) != 0 {
							data[i] = 0xcd
						}
					}
					want := false
					for start := range data {
						for gap := lo; gap <= hi; gap++ {
							end := start + gap + 1
							if end < len(data) && data[start] == 0xab && data[end] == 0xcd {
								want = true
							}
						}
					}
					result := p.Evaluate(context.Background(), data, Limits{})
					got := result.RuleValues["Gaps"] == True
					if result.Outcome == "incomplete" || got != want {
						t.Fatalf("[%d,%d] %x: got %+v want %v", lo, hi, data, result, want)
					}
				}
			}
		}
	}
}

func FuzzCompile(f *testing.F) {
	for _, name := range []string{"exact", "private", "pe"} {
		raw, err := os.ReadFile("testdata/semantics-v1/rules/" + name + ".json")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add([]byte(`{"format":"ceratine-rules-v1"}`))
	f.Add([]byte(`{"a":"\ud800"}`))
	f.Add([]byte(`{"a":1,"a":2}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > MaxRulesBytes {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		p, err := Compile(ctx, raw)
		if err == nil {
			result := p.Evaluate(ctx, []byte("benign"), Limits{Work: 1000})
			if result.Work > 1000 {
				t.Fatal("budget bypass")
			}
		}
	})
}

func FuzzPEAndPatternEvaluation(f *testing.F) {
	rules, err := os.ReadFile("testdata/semantics-v1/rules/pe.json")
	if err != nil {
		f.Fatal(err)
	}
	p, err := Compile(context.Background(), rules)
	if err != nil {
		f.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/semantics-v1/manifest.json")
	if err != nil {
		f.Fatal(err)
	}
	var manifest struct {
		Cases []struct {
			Rules string
			Hex   string `json:"input_hex"`
		}
	}
	if err = json.Unmarshal(raw, &manifest); err != nil {
		f.Fatal(err)
	}
	for _, tc := range manifest.Cases {
		if tc.Rules == "rules/pe.json" {
			data, err := hex.DecodeString(tc.Hex)
			if err != nil {
				f.Fatal(err)
			}
			f.Add(data)
		}
	}
	f.Add([]byte("MZ"))
	f.Add([]byte("benign"))
	f.Add(make([]byte, 64))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		result := p.Evaluate(context.Background(), data, Limits{Work: 100000, Timeout: 100 * time.Millisecond})
		if result.Work > 100000 {
			t.Fatal("work overrun")
		}
		for _, id := range p.DetectionIDs() {
			if result.RuleValues[id] == Unknown && result.Outcome != "incomplete" {
				t.Fatal("false complete", result)
			}
		}
	})
}

func TestUint32Maximum(t *testing.T) {
	raw := changed(t, "hash", func(d map[string]any) {
		firstRule(d)["condition"] = map[string]any{"op": "uint_eq", "width": 32, "offset": 0, "value": uint64(4294967295)}
	})
	result := compileTest(t, raw).Evaluate(context.Background(), []byte{255, 255, 255, 255}, Limits{})
	if result.Outcome != "complete_matches" {
		t.Fatal(result)
	}
}
