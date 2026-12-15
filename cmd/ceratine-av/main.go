package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/Ceratine-Labs/ceratine-av-server/engine"
	"github.com/Ceratine-Labs/ceratine-av-server/scanner"
	"github.com/Ceratine-Labs/ceratine-av-server/snapshot"
	"github.com/Ceratine-Labs/ceratine-av-server/worker"
	"os"
	"os/signal"
	"path/filepath"
)

func main() { os.Exit(run()) }
func run() int {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	if len(os.Args) == 2 && os.Args[1] == "_isolate" {
		return finish(worker.EnterSandbox())
	}
	if len(os.Args) == 2 && os.Args[1] == "_worker" {
		if os.Getenv("CERATINE_ISOLATED_WORKER") != "1" {
			return finish(worker.ErrUnavailable)
		}
		return finish(worker.Serve(ctx, os.Stdin, os.Stdout))
	}
	if len(os.Args) < 2 || (os.Args[1] != "scan" && os.Args[1] != "validate") {
		fmt.Fprintln(os.Stderr, "usage: ceratine-av validate --rules /path/rules.json | scan --rules /path/rules.json --root /approved/root [--file relative/path]")
		return 2
	}
	flags := flag.NewFlagSet(os.Args[1], flag.ContinueOnError)
	rulesPath := flags.String("rules", "", "local rule artifact")
	root := flags.String("root", "", "locally approved root")
	file := flags.String("file", "", "relative regular file")
	if err := flags.Parse(os.Args[2:]); err != nil {
		return 2
	}
	if flags.NArg() != 0 || !filepath.IsAbs(*rulesPath) {
		return finish(errors.New("absolute --rules path required"))
	}
	rules, err := snapshot.ReadLimit(ctx, filepath.Dir(*rulesPath), filepath.Base(*rulesPath), engine.MaxRulesBytes)
	if err != nil {
		return finish(err)
	}
	if len(rules) > engine.MaxRulesBytes {
		return finish(errors.New("rules exceed 1 MiB"))
	}
	executable, err := os.Executable()
	if err != nil {
		return finish(err)
	}
	if os.Args[1] == "validate" {
		session, err := worker.Open(ctx, executable, rules)
		if err != nil {
			return finish(err)
		}
		if err = session.Close(); err != nil {
			return finish(err)
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"valid": true, "engine": engine.EngineID, "semantics": engine.Semantics})
		return 0
	}
	if *file == "" {
		report := scanner.Scan(ctx, executable, rules, *root)
		_ = json.NewEncoder(os.Stdout).Encode(report)
		if report.Outcome == "incomplete" {
			return 2
		}
		if len(report.Matches) > 0 {
			return 1
		}
		return 0
	}
	data, err := snapshot.Read(ctx, *root, *file)
	if err != nil {
		return finish(err)
	}
	result, err := worker.Run(ctx, executable, rules, data)
	_ = json.NewEncoder(os.Stdout).Encode(result)
	if err != nil || result.Outcome == "incomplete" {
		return 2
	}
	if len(result.Matches) > 0 {
		return 1
	}
	return 0
}
func finish(err error) int {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}
