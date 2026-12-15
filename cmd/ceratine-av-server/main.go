package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Ceratine-Labs/ceratine-av-server/central"
	"github.com/Ceratine-Labs/ceratine-av-server/release"
	"github.com/Ceratine-Labs/ceratine-av-server/sources"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

const usage = `usage: ceratine-av-server <command> [options]
  serve             the site, the API and the refreshes
  migrate           apply the database migrations
  admin             let somebody in, or change what they may do
  sync-access       send the list of admins to the Auth Center
  server-key        add the server --name, or make its key new, and print the key
  refresh           read the sources that are due, or one with --source
  keygen            make the Auth Center client key
  public-key        print its public half
  feed-keygen       make a signing key, and print its public half
  publisher-init    record the first signing key
  publisher-next    pin the spare signing key's public half
  publisher-rotate  sign with the spare key from now on
  publisher-trust   print what every client must carry
  list-skip-to      after a restore: give the next list at least --release`

func show(v any) error {
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	return e.Encode(v)
}
func run() error {
	if len(os.Args) < 2 {
		return errors.New(usage)
	}
	command := os.Args[1]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	config := flags.String("config", "", "private configuration JSON file")
	key := flags.String("key", "", "private key file")
	public := flags.String("public-key", "", "a public key as feed-keygen prints it")
	subject := flags.String("subject", "", "exact Auth Center subject; left out, the Auth Center is asked by email")
	email := flags.String("email", "", "an admin's email address")
	name := flags.String("name", "", "an admin's name, or a server's")
	role := flags.String("role", "reviewer", "admin (full access) or reviewer (threats only)")
	enabled := flags.Bool("enabled", true, "may sign in")
	number := flags.Int64("release", 0, "the release number the next list must have at least")
	source := flags.String("source", "", "one source, due or not")
	if err := flags.Parse(os.Args[2:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	switch command {
	case "feed-keygen":
		pub, err := central.GenerateFeedKey(*key)
		if err != nil {
			return err
		}
		return show(map[string]any{"public_key": base64.StdEncoding.EncodeToString(pub), "key_id": release.KeyID(pub)})
	case "keygen":
		v, err := central.GenerateKey(*key)
		if err != nil {
			return err
		}
		return show(v)
	case "public-key":
		v, err := central.LoadKey(*key)
		if err != nil {
			return err
		}
		return show(map[string]any{"keys": []any{v.Public()}})
	case "serve", "migrate", "admin", "sync-access", "server-key", "refresh", "publisher-init", "publisher-next", "publisher-rotate", "publisher-trust", "list-skip-to":
	default:
		return errors.New(usage)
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
	if command == "migrate" {
		if err = store.Migrate(ctx); err != nil {
			return err
		}
		fmt.Println("PostgreSQL migrations applied")
		return nil
	}
	if err = store.CheckSchema(ctx); err != nil {
		return err
	}
	// trust is both public halves for the client's build.
	trust := func(k central.Keys) error {
		var floor uint64
		if err := store.DB.QueryRow(ctx, "SELECT COALESCE(max(release),1) FROM threat_lists").Scan(&floor); err != nil {
			return err
		}
		return show(k.Trust(release.ThreatStream, floor))
	}
	switch command {
	case "publisher-trust":
		k, err := store.Keys(ctx)
		if err != nil {
			return err
		}
		return trust(k)
	case "publisher-next":
		raw, err := base64.StdEncoding.DecodeString(*public)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return errors.New("--public-key: the spare key's public half, as feed-keygen prints it")
		}
		k, err := store.PinNext(ctx, raw)
		if err != nil {
			return err
		}
		return trust(k)
	case "server-key":
		// The key alone on standard output, so it can go straight into a file.
		token, added, err := store.OperatorKey(ctx, *name)
		if err != nil {
			return err
		}
		if added {
			fmt.Fprintln(os.Stderr, "Added "+*name+".")
		} else {
			fmt.Fprintln(os.Stderr, "A new key for "+*name+". The old one has ended.")
		}
		fmt.Println(token)
		return nil
	case "admin":
		if *subject != "" {
			if err = store.SetAdmin(ctx, "operator", central.Admin{Subject: *subject, Email: *email, Name: *name, Role: *role, Enabled: *enabled}); err != nil {
				return err
			}
			fmt.Println("Saved. Run sync-access to tell the Auth Center.")
			return nil
		}
	}
	var publisher *central.Publisher
	if cfg.Publisher != nil {
		if publisher, err = central.LoadPublisher(*cfg.Publisher); err != nil {
			return err
		}
		switch command {
		case "publisher-init":
			if err = store.InitPublisher(ctx, publisher); err != nil {
				return err
			}
			k, err := store.Keys(ctx)
			if err != nil {
				return err
			}
			return trust(k)
		case "publisher-rotate":
			k, err := store.Rotate(ctx, publisher)
			if err != nil {
				return err
			}
			if err = store.Renew(ctx, publisher); err != nil {
				return err
			}
			fmt.Fprintln(os.Stderr, "The spare key signs now. Make and pin a new spare: publisher-next.")
			return trust(k)
		}
		if err = store.CheckPublisher(ctx, publisher); err != nil {
			return err
		}
	} else if command == "publisher-init" || command == "publisher-rotate" {
		return errors.New("the configuration has no publisher")
	}
	if err = store.EnsureSources(ctx); err != nil {
		return err
	}
	if command == "list-skip-to" {
		if err = store.SkipTo(ctx, *number); err == nil {
			err = store.Publish(ctx, publisher, "After a restore")
		}
		return err
	}
	keeper := &central.Keeper{Store: store, Publisher: publisher}
	if command == "refresh" {
		if *source == "" {
			return keeper.Once(ctx)
		}
		src, ok := sources.ByID(*source)
		if !ok {
			return errors.New("there is no such source")
		}
		_, state, err := store.Refresh(ctx, src, nil, "operator")
		if err != nil {
			return err
		}
		if state == "live" {
			err = store.Publish(ctx, publisher, src.Name+" refreshed")
		}
		fmt.Println(src.Name+":", state)
		return err
	}
	auth, err := central.NewAuth(ctx, cfg, store)
	if err != nil {
		return err
	}
	if command == "admin" {
		if err = auth.AddAdmin(ctx, "operator", *email, *name, *role); err != nil {
			return err
		}
		fmt.Println("Saved, and the Auth Center knows.")
		return nil
	}
	if command == "sync-access" {
		if err = auth.SyncAccess(ctx, "operator"); err != nil {
			return err
		}
		fmt.Println("The Auth Center has the list of admins.")
		return nil
	}
	if err = store.Recover(ctx); err != nil {
		return err
	}
	app, err := central.NewServer(store, auth, keeper)
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: cfg.Listen, Handler: app.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 150 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	done := make(chan struct{})
	go func() { defer close(done); keeper.Run(ctx) }()
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				c, stop := context.WithTimeout(ctx, 15*time.Second)
				_ = store.Cleanup(c)
				stop()
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		<-ctx.Done()
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_ = srv.Shutdown(c)
	}()
	fmt.Println("The threat database listens on", cfg.Listen)
	if err = srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-done
	return nil
}
