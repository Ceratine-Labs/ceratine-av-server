package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/Ceratine-Labs/ceratine-av-server/engine"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func binaryForTest(t *testing.T) string {
	t.Helper()
	path := os.Getenv("CERATINE_TEST_WORKER")
	if path == "" {
		t.Skip("set CERATINE_TEST_WORKER to a freshly built static CLI for OS isolation tests")
	}
	return path
}
func readRules(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "engine", "testdata", "semantics-v1", "rules", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestIsolatedAcceptance(t *testing.T) {
	binaryPath := binaryForTest(t)
	raw, err := os.ReadFile("../engine/testdata/semantics-v1/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Cases []struct {
			ID, Rules string
			Hex       string `json:"input_hex"`
			Hash      string `json:"sha256"`
			Expected  struct {
				Values  map[string]engine.Truth `json:"rule_values"`
				Matches []string
				Outcome string
			}
		}
	}
	if err = json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Cases) != 38 {
		t.Fatal("changed acceptance baseline")
	}
	var session *Session
	last := ""
	defer func() {
		if session != nil {
			session.Close()
		}
	}()
	for _, tc := range manifest.Cases {
		if tc.Rules != last {
			if session != nil {
				if err = session.Close(); err != nil {
					t.Fatal(err)
				}
			}
			rules, err := os.ReadFile(filepath.Join("..", "engine", "testdata", "semantics-v1", tc.Rules))
			if err != nil {
				t.Fatal(err)
			}
			session, err = Open(context.Background(), binaryPath, rules)
			if err != nil {
				t.Fatal(tc.ID, err)
			}
			last = tc.Rules
		}
		t.Run(tc.ID, func(t *testing.T) {
			data, err := hex.DecodeString(tc.Hex)
			if err != nil {
				t.Fatal(err)
			}
			result, err := session.Scan(data)
			if err != nil {
				t.Fatal(err)
			}
			if result.SHA256 != tc.Hash || result.Outcome != tc.Expected.Outcome || !reflect.DeepEqual(result.Matches, tc.Expected.Matches) || !reflect.DeepEqual(result.RuleValues, tc.Expected.Values) {
				t.Fatalf("got %+v want %+v", result, tc.Expected)
			}
		})
	}
}

func TestCancellationRetainsWorkerEvidence(t *testing.T) {
	binaryPath := binaryForTest(t)
	data := make([]byte, engine.MaxFileBytes)
	var document map[string]any
	if err := json.Unmarshal(readRules(t, "exact"), &document); err != nil {
		t.Fatal(err)
	}
	rule := document["rules"].([]any)[0].(map[string]any)
	rule["id"] = "A"
	rule["patterns"] = []any{}
	rule["condition"] = map[string]any{"op": "sha256_eq", "value": fmt.Sprintf("%x", sha256.Sum256(data))}
	second := map[string]any{"id": "B", "kind": "detection", "sources": []string{"fixture_source"}, "patterns": []any{map[string]any{"id": "slow", "tokens": []any{map[string]any{"op": "bytes", "value": "0f", "mask": "0f"}}}}, "condition": map[string]any{"op": "pattern", "id": "slow"}}
	document["rules"] = []any{rule, second}
	rules, _ := json.Marshal(document)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	session, err := Open(ctx, binaryPath, rules)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	result, err := session.scan(data, func(string) { cancel() })
	_ = session.Close()
	if err == nil || result.Outcome != "incomplete" || !reflect.DeepEqual(result.Matches, []string{"A"}) {
		t.Fatalf("%+v %v", result, err)
	}
	if time.Since(start) > 6*time.Second {
		t.Fatal("worker did not stop promptly")
	}
}

func TestProtocolBounds(t *testing.T) {
	for _, length := range []uint32{0, engine.MaxRulesBytes + 1} {
		var input bytes.Buffer
		_ = binary.Write(&input, binary.BigEndian, length)
		if err := Serve(context.Background(), &input, &bytes.Buffer{}); err == nil {
			t.Fatal("accepted rules length", length)
		}
	}
	var input bytes.Buffer
	_ = writeFrame(&input, readRules(t, "exact"))
	_ = binary.Write(&input, binary.BigEndian, uint32(engine.MaxFileBytes+1))
	if err := Serve(context.Background(), &input, &bytes.Buffer{}); err == nil {
		t.Fatal("accepted oversized snapshot")
	}
	budget := &outputBudget{out: &bytes.Buffer{}, remaining: 3}
	if _, err := budget.Write([]byte("four")); err == nil {
		t.Fatal("output cap ignored")
	}
	partial := engine.Result{SHA256: strings.Repeat("0", 64), Bytes: 0}
	result := engine.Result{Engine: engine.EngineID, Semantics: engine.Semantics, Coverage: engine.Coverage, SHA256: partial.SHA256, Bytes: 0, Outcome: "complete_no_match", Matches: []string{}, Errors: []string{}, RuleValues: map[string]engine.Truth{"Public": engine.False, "Helper": engine.Unknown}}
	detections := map[string]bool{"Public": true}
	if err := validateResult(result, partial, map[string]bool{}, detections); err != nil {
		t.Fatal("irrelevant private unknown", err)
	}
	result.RuleValues["Public"] = engine.Unknown
	if err := validateResult(result, partial, map[string]bool{}, detections); err == nil {
		t.Fatal("false complete with unknown public rule")
	}
	delete(result.RuleValues, "Public")
	if err := validateResult(result, partial, map[string]bool{}, detections); err == nil {
		t.Fatal("missing public rule")
	}
}

func TestUnavailableDoesNotEvaluate(t *testing.T) {
	result, err := Run(context.Background(), "/nonexistent/ceratine-av", readRules(t, "exact"), []byte("CERATINE"))
	if err == nil || result.Outcome != "incomplete" || len(result.Matches) != 0 {
		t.Fatal(result, err)
	}
}
