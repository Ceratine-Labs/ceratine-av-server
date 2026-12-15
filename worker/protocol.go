// Package worker supervises bounded native evaluation in an OS-isolated process.
package worker

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"github.com/Ceratine-Labs/ceratine-av-server/engine"
	"io"
)

const MaxOutput = 256 << 10
const MaxFiles = 5000
const MaxTotalBytes = 512 << 20

var ErrUnavailable = errors.New("native process isolation unavailable")

type Event struct {
	Detections []string       `json:"detections,omitempty"`
	Event      string         `json:"event"`
	Artifact   string         `json:"artifact_sha256,omitempty"`
	SHA256     string         `json:"sha256,omitempty"`
	Rule       string         `json:"rule,omitempty"`
	Result     *engine.Result `json:"result,omitempty"`
	Error      string         `json:"error,omitempty"`
}

type outputBudget struct {
	out       io.Writer
	remaining int
}

func (b *outputBudget) Write(p []byte) (int, error) {
	if len(p) > b.remaining {
		return 0, errors.New("worker output limit")
	}
	n, err := b.out.Write(p)
	b.remaining -= n
	return n, err
}

// Serve compiles one artifact, then evaluates a stream of immutable snapshots.
// Input is uint32 rules length + rules, then repeated uint32 file length + file.
// EOF between frames ends the scan. All integers use big endian encoding.
// The supervisor must establish kernel isolation before calling Serve.
func Serve(ctx context.Context, input io.Reader, output io.Writer) error {
	var length uint32
	if err := binary.Read(input, binary.BigEndian, &length); err != nil {
		return err
	}
	if length == 0 || length > engine.MaxRulesBytes {
		return errors.New("worker rules limit")
	}
	rules := make([]byte, int(length))
	if _, err := io.ReadFull(input, rules); err != nil {
		return err
	}
	encoder := json.NewEncoder(&outputBudget{out: output, remaining: MaxOutput})
	program, err := engine.Compile(ctx, rules)
	if err != nil {
		return encoder.Encode(Event{Event: "error", Error: "rule validation failed: " + err.Error()})
	}
	if err = encoder.Encode(Event{Event: "ready", Artifact: program.ArtifactSHA256(), Detections: program.DetectionIDs()}); err != nil {
		return err
	}
	files, total, matches, diagnostics := 0, 0, 0, 0
	for {
		if err := binary.Read(input, binary.BigEndian, &length); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if length > engine.MaxFileBytes || files == MaxFiles || int(length) > MaxTotalBytes-total {
			return errors.New("worker scan input limit")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		data := make([]byte, int(length))
		if _, err := io.ReadFull(input, data); err != nil {
			return err
		}
		files++
		total += len(data)
		var writeErr error
		result := program.EvaluateWithObserver(ctx, data, engine.Limits{Matches: engine.MaxMatches - matches, Errors: engine.MaxErrors - diagnostics}, func(rule, hash string) {
			if writeErr == nil {
				writeErr = encoder.Encode(Event{Event: "match", SHA256: hash, Rule: rule})
			}
		})
		if writeErr != nil {
			return writeErr
		}
		matches += len(result.Matches)
		diagnostics += len(result.Errors)
		if err = encoder.Encode(Event{Event: "result", Result: &result}); err != nil {
			return err
		}
		if matches >= engine.MaxMatches || diagnostics >= engine.MaxErrors {
			return nil
		}
	}
}
