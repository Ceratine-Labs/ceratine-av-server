package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Ceratine-Labs/ceratine-av-server/central"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) < 2 {
		return errors.New("usage: ceratine-av-server keygen|public-key|migrate|staff|sync-access|serve [options]")
	}
	command := os.Args[1]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	config := flags.String("config", "", "private configuration JSON file")
	key := flags.String("key", "", "private key file")
	subject := flags.String("subject", "", "exact Auth Center subject")
	email := flags.String("email", "", "staff email")
	name := flags.String("name", "", "staff name")
	role := flags.String("role", "reviewer", "admin or reviewer")
	enabled := flags.Bool("enabled", true, "enable staff access")
	if err := flags.Parse(os.Args[2:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if command == "keygen" {
		v, e := central.GenerateKey(*key)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(v)
	}
	if command == "public-key" {
		v, e := central.LoadKey(*key)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"keys": []any{v.Public()}})
	}
	cfg, err := central.LoadConfig(*config)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	dbctx, dbCancel := context.WithTimeout(ctx, 15*time.Second)
	store, err := central.OpenStore(dbctx, cfg.DatabaseURL)
	dbCancel()
	if err != nil {
		return err
	}
	defer store.DB.Close()
	if command != "migrate" {
		if err = store.CheckSchema(ctx); err != nil {
			return err
		}
	}
	switch command {
	case "migrate":
		if err = store.Migrate(ctx); err != nil {
			return err
		}
		fmt.Println("PostgreSQL migrations applied")
		return nil
	case "staff":
		if err = store.SetStaff(ctx, "operator", central.Staff{Subject: *subject, Email: *email, Name: *name, Role: *role, Enabled: *enabled}); err != nil {
			return err
		}
		fmt.Println("Staff access saved; Auth Center sync pending")
		return nil
	case "serve", "sync-access":
	default:
		return errors.New("unknown command")
	}
	auth, err := central.NewAuth(ctx, cfg, store)
	if err != nil {
		return err
	}
	if command == "sync-access" {
		if err = auth.SyncAccess(ctx, "operator"); err != nil {
			return err
		}
		fmt.Println("Staff access synced")
		return nil
	}
	// Worker identity pins test evidence to the actual executable, not a mutable
	// configured label. Keep deployment binaries immutable while serving.
	f, err := os.Open(cfg.WorkerPath)
	if err != nil {
		return errors.New("worker executable unavailable")
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 128<<20 {
		f.Close()
		return errors.New("worker must be a regular executable, not writable by other users, up to 128 MiB")
	}
	h := sha256.New()
	_, err = io.Copy(h, io.LimitReader(f, (128<<20)+1))
	f.Close()
	if err != nil {
		return err
	}
	app, err := central.NewServer(store, auth, central.NativeValidator{Executable: cfg.WorkerPath, Build: hex.EncodeToString(h.Sum(nil))})
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: cfg.Listen, Handler: app.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 160 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	cleanupDone := make(chan struct{})
	defer close(cleanupDone)
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				c, done := context.WithTimeout(ctx, 15*time.Second)
				_ = store.Cleanup(c)
				done()
			case <-cleanupDone:
				return
			}
		}
	}()
	go func() {
		<-ctx.Done()
		c, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		_ = srv.Shutdown(c)
	}()
	fmt.Println("Ceratine AV staff service listening on", cfg.Listen)
	if err = srv.ListenAndServe(); errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
