package worker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Ceratine-Labs/ceratine-av-server/engine"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"
)

var ruleID = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
var slot = make(chan struct{}, 1)

// Session owns one isolated process and one compiled artifact. Calls to Scan and
// Close must be serialized by the caller. Cancellation may come from any thread.
// Only one session can run in this supervisor process at a time.
type Session struct {
	detections                                      map[string]bool
	ctx                                             context.Context
	cancel                                          context.CancelFunc
	cmd                                             *exec.Cmd
	input                                           io.WriteCloser
	output                                          io.ReadCloser
	scanner                                         *bufio.Scanner
	cleanup                                         func()
	done                                            chan struct{}
	once                                            sync.Once
	closeErr                                        error
	bytes, files, totalOutput, matches, diagnostics int
	failed                                          bool
}

// Open never falls back to in-process evaluation. No rule bytes reach a process
// until the Linux launcher has checked its actual kernel cgroup limits.
func Open(ctx context.Context, executable string, rules []byte) (*Session, error) {
	if len(rules) == 0 || len(rules) > engine.MaxRulesBytes {
		return nil, errors.New("worker rules limit")
	}
	if !filepath.IsAbs(executable) {
		return nil, errors.New("absolute worker executable required")
	}
	info, err := os.Lstat(executable)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return nil, errors.New("worker executable unavailable or writable by other users")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	select {
	case slot <- struct{}{}:
	case <-ctx.Done():
		cancel()
		return nil, ctx.Err()
	}
	release := true
	defer func() {
		if release {
			cancel()
			<-slot
		}
	}()
	cmd, cleanup, err := sandbox(ctx, executable)
	if err != nil {
		return nil, err
	}
	input, err := cmd.StdinPipe()
	if err != nil {
		cleanup()
		return nil, err
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		input.Close()
		cleanup()
		return nil, err
	}
	cmd.Stderr = io.Discard
	if err = cmd.Start(); err != nil {
		input.Close()
		output.Close()
		cleanup()
		return nil, fmt.Errorf("%w: launcher start failed", ErrUnavailable)
	}
	s := &Session{ctx: ctx, cancel: cancel, cmd: cmd, input: input, output: output, cleanup: cleanup, done: make(chan struct{})}
	s.scanner = bufio.NewScanner(output)
	s.scanner.Buffer(make([]byte, 4096), MaxOutput)
	release = false
	go func() {
		select {
		case <-ctx.Done():
			input.Close()
			output.Close()
			cleanup()
		case <-s.done:
		}
	}()
	fail := func(err error) (*Session, error) { s.failed = true; s.Close(); return nil, err }
	if err = writeFrame(input, rules); err != nil {
		return fail(fmt.Errorf("%w: rule input failed", ErrUnavailable))
	}
	event, err := s.next()
	if err != nil {
		return fail(fmt.Errorf("%w: %v", ErrUnavailable, err))
	}
	if event.Event == "error" && len(event.Error) <= 512 {
		return fail(errors.New(event.Error))
	}
	if event.Event != "ready" || event.Artifact != fmt.Sprintf("%x", sha256.Sum256(rules)) || event.SHA256 != "" || event.Rule != "" || event.Result != nil || event.Error != "" {
		return fail(errors.New("worker compilation failed or invalid ready event"))
	}
	if len(event.Detections) == 0 || len(event.Detections) > 256 {
		return fail(errors.New("invalid detection inventory"))
	}
	s.detections = map[string]bool{}
	for _, id := range event.Detections {
		if !ruleID.MatchString(id) || s.detections[id] {
			return fail(errors.New("invalid detection inventory"))
		}
		s.detections[id] = true
	}
	return s, nil
}

func writeFrame(w io.Writer, data []byte) error {
	if err := binary.Write(w, binary.BigEndian, uint32(len(data))); err != nil {
		return err
	}
	_, err := io.Copy(w, bytes.NewReader(data))
	return err
}

func (s *Session) next() (Event, error) {
	var event Event
	if err := s.ctx.Err(); err != nil {
		return event, err
	}
	if !s.scanner.Scan() {
		if err := s.ctx.Err(); err != nil {
			return event, err
		}
		if err := s.scanner.Err(); err != nil {
			return event, err
		}
		return event, io.ErrUnexpectedEOF
	}
	line := s.scanner.Bytes()
	s.totalOutput += len(line) + 1
	if s.totalOutput > MaxOutput {
		return event, errors.New("worker output limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&event); err != nil {
		return event, errors.New("invalid worker event")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return event, errors.New("trailing worker event data")
	}
	return event, nil
}

func (s *Session) Scan(snapshot []byte) (engine.Result, error) { return s.scan(snapshot, nil) }
func (s *Session) scan(snapshot []byte, observed func(string)) (engine.Result, error) {
	partial := engine.Result{Engine: engine.EngineID, Semantics: engine.Semantics, Coverage: engine.Coverage, Bytes: len(snapshot), Outcome: "incomplete", Matches: []string{}, Errors: []string{}, RuleValues: map[string]engine.Truth{}}
	fail := func(err error) (engine.Result, error) {
		s.failed = true
		s.cancel()
		partial.Errors = append(partial.Errors, err.Error())
		sort.Strings(partial.Matches)
		return partial, err
	}
	if s.failed || s.ctx.Err() != nil {
		return fail(errors.New("worker session unavailable"))
	}
	if len(snapshot) > engine.MaxFileBytes || s.files == MaxFiles || len(snapshot) > MaxTotalBytes-s.bytes || s.matches >= engine.MaxMatches || s.diagnostics >= engine.MaxErrors {
		return fail(errors.New("worker scan input or output limit"))
	}
	partial.SHA256 = fmt.Sprintf("%x", sha256.Sum256(snapshot))
	s.files++
	s.bytes += len(snapshot)
	if err := writeFrame(s.input, snapshot); err != nil {
		return fail(err)
	}
	seen := map[string]bool{}
	for {
		event, err := s.next()
		if err != nil {
			return fail(err)
		}
		if event.Artifact != "" || len(event.Detections) > 0 {
			return fail(errors.New("unexpected artifact event"))
		}
		switch event.Event {
		case "match":
			if event.SHA256 != partial.SHA256 || !s.detections[event.Rule] || event.Result != nil || event.Error != "" || seen[event.Rule] || s.matches+len(seen) >= engine.MaxMatches {
				return fail(errors.New("invalid worker match evidence"))
			}
			seen[event.Rule] = true
			partial.Matches = append(partial.Matches, event.Rule)
			partial.RuleValues[event.Rule] = engine.True
			if observed != nil {
				observed(event.Rule)
			}
		case "result":
			if event.Result == nil || event.Rule != "" || event.Error != "" || event.SHA256 != "" {
				return fail(errors.New("invalid final event"))
			}
			if err := validateResult(*event.Result, partial, seen, s.detections); err != nil {
				return fail(err)
			}
			if err := s.ctx.Err(); err != nil {
				return fail(err)
			}
			s.matches += len(seen)
			s.diagnostics += len(event.Result.Errors)
			if s.diagnostics > engine.MaxErrors {
				return fail(errors.New("worker diagnostics limit"))
			}
			return *event.Result, nil
		default:
			return fail(errors.New("unexpected worker event"))
		}
	}
}

func (s *Session) Close() error {
	s.once.Do(func() {
		s.input.Close()
		// A healthy worker returns promptly on EOF. Cancellation also stops the
		// transient unit, including descendants; closing pipes alone is insufficient.
		if s.failed {
			s.cancel()
			s.cleanup()
		}
		waited := make(chan error, 1)
		go func() { waited <- s.cmd.Wait() }()
		select {
		case s.closeErr = <-waited:
		case <-time.After(2 * time.Second):
			s.cancel()
			s.cleanup()
			s.closeErr = <-waited
		}
		close(s.done)
		s.cancel()
		s.output.Close()
		s.cleanup()
		<-slot
	})
	return s.closeErr
}

func Run(ctx context.Context, executable string, rules, snapshot []byte) (engine.Result, error) {
	s, err := Open(ctx, executable, rules)
	if err != nil {
		return engine.Result{Engine: engine.EngineID, Semantics: engine.Semantics, Coverage: engine.Coverage, Outcome: "incomplete", Matches: []string{}, Errors: []string{err.Error()}, RuleValues: map[string]engine.Truth{}}, err
	}
	result, err := s.Scan(snapshot)
	closeErr := s.Close()
	if err == nil && closeErr != nil {
		result.Outcome = "incomplete"
		result.Errors = append(result.Errors, "worker exit failure")
		err = closeErr
	}
	return result, err
}

func validateResult(result, partial engine.Result, seen, detections map[string]bool) error {
	if result.Engine != engine.EngineID || result.Semantics != engine.Semantics || result.Coverage != engine.Coverage || result.Bytes != partial.Bytes || result.Work > engine.MaxWork {
		return errors.New("worker identity or bounds mismatch")
	}
	if result.SHA256 != partial.SHA256 && !(result.SHA256 == "" && result.Outcome == "incomplete") {
		return errors.New("worker snapshot mismatch")
	}
	if len(result.Matches) != len(seen) || len(result.Errors) > engine.MaxErrors || len(result.RuleValues) > 256 {
		return errors.New("worker result bounds mismatch")
	}
	if result.Outcome != "incomplete" && result.Outcome != "complete_no_match" && result.Outcome != "complete_matches" {
		return errors.New("invalid worker outcome")
	}
	if result.Outcome == "complete_no_match" && len(seen) > 0 || result.Outcome == "complete_matches" && len(seen) == 0 {
		return errors.New("contradictory worker verdict")
	}
	prior := ""
	for _, id := range result.Matches {
		if !seen[id] || id <= prior || result.RuleValues[id] != engine.True {
			return errors.New("worker evidence mismatch")
		}
		prior = id
	}
	for id, value := range result.RuleValues {
		if !ruleID.MatchString(id) || (value != engine.True && value != engine.False && value != engine.Unknown) {
			return errors.New("invalid rule result")
		}
		if value == engine.Unknown && detections[id] && result.Outcome != "incomplete" {
			return errors.New("complete verdict with unknown rule")
		}
	}
	for id := range detections {
		value, ok := result.RuleValues[id]
		if !ok {
			return errors.New("missing detection result")
		}
		if value == engine.True && !seen[id] && result.Outcome != "incomplete" {
			return errors.New("unreported detection")
		}
	}
	for _, message := range result.Errors {
		if len(message) > 512 {
			return errors.New("worker diagnostic limit")
		}
	}
	return nil
}
