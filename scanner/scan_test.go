//go:build linux

package scanner

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestRootReportIncludesCoverageGaps(t *testing.T) {
	binary := os.Getenv("CERATINE_TEST_WORKER")
	if binary == "" {
		t.Skip("set CERATINE_TEST_WORKER for isolated root scanning")
	}
	rules, err := os.ReadFile("../engine/testdata/semantics-v1/rules/exact.json")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err = os.WriteFile(filepath.Join(root, "match"), []byte("CERATINE"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "other"), []byte("benign"), 0600); err != nil {
		t.Fatal(err)
	}
	report := Scan(context.Background(), binary, rules, root)
	if report.Outcome != "complete_matches" || report.FilesCompleted != 2 || len(report.Matches) != 1 {
		t.Fatalf("%+v", report)
	}
	if err = os.Symlink("match", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	report = Scan(context.Background(), binary, rules, root)
	if report.Outcome != "incomplete" || report.FilesSkipped != 1 || len(report.Matches) != 1 {
		t.Fatalf("%+v", report)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	report = Scan(ctx, binary, rules, root)
	if report.Outcome != "incomplete" || len(report.Errors) == 0 {
		t.Fatalf("%+v", report)
	}
}
