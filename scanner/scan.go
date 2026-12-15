// Package scanner coordinates bounded root traversal and one isolated worker.
package scanner

import (
	"context"
	"errors"
	"fmt"
	"github.com/Ceratine-Labs/ceratine-av-server/engine"
	"github.com/Ceratine-Labs/ceratine-av-server/snapshot"
	"github.com/Ceratine-Labs/ceratine-av-server/worker"
	"time"
)

type Evidence struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Rule   string `json:"rule"`
}
type Report struct {
	Engine         string     `json:"engine"`
	Outcome        string     `json:"outcome"`
	FilesAttempted int        `json:"files_attempted"`
	FilesCompleted int        `json:"files_completed"`
	FilesSkipped   int        `json:"files_skipped"`
	SnapshotBytes  int        `json:"snapshot_bytes"`
	Matches        []Evidence `json:"matches"`
	Errors         []string   `json:"errors"`
}

// Scan scans one locally approved root. No feed or rule may select scan roots.
func Scan(ctx context.Context, executable string, rules []byte, root string) Report {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	report := Report{Engine: engine.EngineID, Outcome: "incomplete", Matches: []Evidence{}, Errors: []string{}}
	record := func(message string) {
		if len(report.Errors) < engine.MaxErrors {
			report.Errors = append(report.Errors, message)
		}
	}
	session, err := worker.Open(ctx, executable, rules)
	if err != nil {
		record(err.Error())
		return report
	}
	incomplete := false
	err = snapshot.Walk(ctx, root, func(path string, gap error) error {
		if report.FilesAttempted+report.FilesSkipped >= worker.MaxFiles {
			return errors.New("file limit")
		}
		if len(report.Errors) >= engine.MaxErrors || len(report.Matches) >= engine.MaxMatches {
			return errors.New("scan output limit")
		}
		if gap != nil {
			report.FilesSkipped++
			record(fmt.Sprintf("%s: %v", path, gap))
			incomplete = true
			return nil
		}
		report.FilesAttempted++
		data, err := snapshot.ReadLimit(ctx, root, path, min(engine.MaxFileBytes, worker.MaxTotalBytes-report.SnapshotBytes))
		if err != nil {
			record(fmt.Sprintf("%s: %v", path, err))
			incomplete = true
			return nil
		}
		if len(data) > worker.MaxTotalBytes-report.SnapshotBytes {
			return errors.New("total snapshot byte limit")
		}
		report.SnapshotBytes += len(data)
		result, err := session.Scan(data)
		for _, id := range result.Matches {
			if len(report.Matches) >= engine.MaxMatches {
				return errors.New("scan match limit")
			}
			report.Matches = append(report.Matches, Evidence{path, result.SHA256, id})
		}
		for _, message := range result.Errors {
			record(fmt.Sprintf("%s: %s", path, message))
		}
		if result.Outcome == "incomplete" {
			incomplete = true
		} else {
			report.FilesCompleted++
		}
		return err
	})
	if err != nil {
		record(err.Error())
		incomplete = true
		cancel()
	}
	if err = session.Close(); err != nil {
		record("worker did not finish successfully")
		incomplete = true
	}
	if ctx.Err() != nil {
		record(ctx.Err().Error())
		incomplete = true
	}
	if !incomplete {
		report.Outcome = "complete_no_match"
		if len(report.Matches) > 0 {
			report.Outcome = "complete_matches"
		}
	}
	return report
}
