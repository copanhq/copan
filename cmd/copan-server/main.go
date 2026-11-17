// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Command copan-server receives agent data, runs checks and serves the dashboard.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/copanhq/copan/gen/copan/agent/v1/agentv1connect"
	"github.com/copanhq/copan/internal/server/alerts"
	"github.com/copanhq/copan/internal/server/api"
	"github.com/copanhq/copan/internal/server/auth"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/ingest"
	"github.com/copanhq/copan/internal/server/jobs"
	"github.com/copanhq/copan/internal/server/secrets"
	"github.com/copanhq/copan/internal/server/web"
	webui "github.com/copanhq/copan/web"
)

var version = "0.1.0-dev"

const usage = `copan-server — Çopan monitoring server

Usage:
  copan-server <command> [flags]

Commands:
  serve      run the HTTP server (agent ingest, /install.sh, /download) and background jobs
  migrate    apply database migrations (migrate status: show versions)
  enroll     add a server and print its one-time enrollment token
  user       manage dashboard users: add, list, passwd, role, disable, enable, remove
  channel    manage alert channels: add, list, test, enable, disable, remove, types
  alerts     show open alerts (--all: recent ones too)
  checks     show external check results
  vulns      vulnerabilities across the fleet (vulns sync: ask OSV now)
  eol        end-of-life runtimes, frameworks and OSes (eol sync: refresh now)
  packages   where a package is used: packages --name laravel/framework
  release    agent releases for self-update: release add [--latest] v0.3.0 | BINARY..., release list
  version    print version

Environment:
  COPAN_DATABASE_URL   postgres://user:pass@host:5432/copan   (required)
  COPAN_LISTEN         listen address (default 127.0.0.1:8080; put nginx in front)
  COPAN_PUBLIC_URL     URL agents use, e.g. https://monitor.company.tm
  COPAN_DOWNLOAD_DIR   agent binaries for /download (default /var/lib/copan-server/dist)
  COPAN_RELEASE_KEYS   release public keys for "release add" (default: the official ones)
  COPAN_RELEASE_URL    where "release add VERSION" downloads from (default: GitHub releases)
`

// Agent inventories with thousands of packages per site are big; the agent
// gzips them, this caps the decoded size.
const maxRequestBytes = 16 << 20

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(execute(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func execute(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	log := slog.New(slog.NewTextHandler(stderr, nil))
	slog.SetDefault(log)
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch cmd, rest := args[0], args[1:]; cmd {
	case "serve":
		err = cmdServe(ctx, rest, stderr, log)
	case "migrate":
		err = cmdMigrate(ctx, rest, stdout, log)
	case "enroll":
		err = cmdEnroll(ctx, rest, stdout, stderr)
	case "user":
		err = cmdUser(ctx, rest, os.Stdin, stdout, stderr)
	case "channel":
		err = cmdChannel(ctx, rest, stdout, stderr)
	case "alerts":
		err = cmdAlerts(ctx, rest, stdout, stderr)
	case "checks":
		err = cmdChecks(ctx, rest, stdout, stderr)
	case "vulns":
		err = cmdVulns(ctx, rest, stdout, stderr, log)
	case "eol":
		err = cmdEOL(ctx, rest, stdout, stderr, log)
	case "packages":
		err = cmdPackages(ctx, rest, stdout, stderr)
	case "release":
		err = cmdRelease(ctx, rest, stdout, stderr)
	case "version", "--version":
		fmt.Fprintln(stdout, version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "copan-server: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(stderr, "copan-server: %v\n", err)
		return 1
	}
	return 0
}

type env struct {
	databaseURL, listen, publicURL, downloadDir string
}

func loadEnv() (env, error) {
	e := env{
		databaseURL: os.Getenv("COPAN_DATABASE_URL"),
		listen:      cmpOr(os.Getenv("COPAN_LISTEN"), "127.0.0.1:8080"),
		publicURL:   strings.TrimRight(os.Getenv("COPAN_PUBLIC_URL"), "/"),
		downloadDir: cmpOr(os.Getenv("COPAN_DOWNLOAD_DIR"), "/var/lib/copan-server/dist"),
	}
	if e.databaseURL == "" {
		return e, errors.New("COPAN_DATABASE_URL is not set")
	}
	if e.publicURL == "" {
		e.publicURL = "http://" + e.listen
	}
	return e, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func open(ctx context.Context) (env, *pgxpool.Pool, error) {
	e, err := loadEnv()
	if err != nil {
		return e, nil, err
	}
	pool, err := db.Open(ctx, e.databaseURL)
	return e, pool, err
}

// ---- serve ----

func cmdServe(ctx context.Context, args []string, stderr io.Writer, log *slog.Logger) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(stderr)
	migrate := flags.Bool("migrate", false, "apply pending migrations before serving")
	if err := flags.Parse(args); err != nil {
		return err
	}

	e, pool, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()

	if *migrate {
		if err := migrateAll(ctx, pool, log); err != nil {
			return err
		}
	}
	if cur, target, err := db.Pending(ctx, pool); err != nil {
		return err
	} else if cur < target {
		return fmt.Errorf("database schema is at version %d, this server needs %d: run `copan-server migrate` (or serve --migrate)", cur, target)
	}
	if err := jobs.Validate(ctx, pool); err != nil {
		return err
	}

	// The key that seals alert channel secrets; created on first start.
	box, keyPath, created, err := secrets.Load(os.Getenv, secrets.DefaultFile, true)
	if err != nil {
		return err
	}
	if created {
		log.Warn("generated a secret key for alert channel secrets: back it up, without it channels must be added again", "path", keyPath)
	}
	if n, err := alerts.SealChannels(ctx, pool, box); err != nil {
		return fmt.Errorf("encrypt channel secrets: %w", err)
	} else if n > 0 {
		log.Info("encrypted channel secrets stored before encryption", "channels", n)
	}

	// Background work: checks, alert evaluation, notifications, housekeeping.
	river, err := jobs.NewClient(jobs.Deps{Pool: pool, Log: log, Secrets: box})
	if err != nil {
		return err
	}
	if err := river.Start(ctx); err != nil {
		return fmt.Errorf("start jobs: %w", err)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := river.Stop(sctx); err != nil {
			log.Warn("jobs did not stop cleanly", "err", err)
		}
	}()

	srv := &http.Server{
		Addr:              e.listen,
		Handler:           router(pool, e, box, log),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}

	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("copan-server listening", "addr", e.listen, "version", version, "public_url", e.publicURL, "download_dir", e.downloadDir)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	log.Info("shutting down")
	return srv.Shutdown(sctx)
}

func router(pool *pgxpool.Pool, e env, box *secrets.Box, log *slog.Logger) http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RealIP, middleware.Recoverer)

	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := pool.Ping(ctx); err != nil {
			http.Error(w, "database unreachable", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok\n"))
	})
	r.Get("/install.sh", web.InstallScript)
	r.Get("/download/{file}", web.Downloads(e.downloadDir))
	r.Get("/download/{version}/{file}", web.Downloads(e.downloadDir))

	// Connect: one handler per procedure under /copan.agent.v1.AgentService/.
	cs := connect.NewServer(ingest.Auth(db.New(pool)))
	agentv1connect.RegisterAgentServiceHandler(cs, ingest.New(pool, log))
	rpc := http.NewServeMux()
	connecthttp.Mount(rpc, cs, connecthttp.WithReadMaxBytes(maxRequestBytes))
	r.Handle("/copan.agent.v1.AgentService/*", rpc)

	// Dashboard: JSON API behind cookie sessions, and the embedded React app.
	au := auth.New(pool, strings.HasPrefix(e.publicURL, "https://"), log)
	dashboard := &api.API{Pool: pool, Auth: au, Log: log, PublicURL: e.publicURL, Secrets: box, Version: version}
	r.Mount("/api", au.Sessions.LoadAndSave(dashboard.Handler()))
	r.Get("/*", webui.Handler().ServeHTTP)
	return r
}

// ---- migrate ----

func cmdMigrate(ctx context.Context, args []string, stdout io.Writer, log *slog.Logger) error {
	_, pool, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()

	if len(args) > 0 && args[0] == "status" {
		cur, target, err := db.Pending(ctx, pool)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "schema version %d, latest %d\n", cur, target)
		if err := jobs.Validate(ctx, pool); err != nil {
			fmt.Fprintf(stdout, "job queue: %v\n", err)
		} else {
			fmt.Fprintln(stdout, "job queue schema up to date")
		}
		return nil
	}
	if len(args) > 0 && args[0] != "up" {
		return fmt.Errorf("migrate: unknown subcommand %q (up, status)", args[0])
	}
	if err := migrateAll(ctx, pool, log); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "schema is up to date")
	return nil
}

// migrateAll applies copan's migrations, then River's.
func migrateAll(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger) error {
	applied, err := db.Migrate(ctx, pool)
	if err != nil {
		return err
	}
	if len(applied) > 0 {
		log.Info("migrations applied", "versions", applied)
	}
	rv, err := jobs.Migrate(ctx, pool)
	if err != nil {
		return err
	}
	if len(rv) > 0 {
		log.Info("job queue migrations applied", "versions", rv)
	}
	return nil
}

// ---- enroll ----

func cmdEnroll(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("enroll", flag.ContinueOnError)
	flags.SetOutput(stderr)
	name := flags.String("name", "", "server name shown in the dashboard (required)")
	ttl := flags.Duration("ttl", ingest.DefaultEnrollTTL, "how long the token can be used")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" {
		return errors.New("enroll: --name is required")
	}
	e, pool, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()

	token, id, err := ingest.Enroll(ctx, pool, strings.TrimSpace(*name), *ttl)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "server %d %q: enrollment token (valid %s, single use):\n\n  %s\n\n", id, *name, *ttl, token)
	fmt.Fprintf(stdout, "Install the agent on that server:\n\n  curl -fsSL %s/install.sh | sudo sh -s -- --server %s --enroll %s\n",
		e.publicURL, e.publicURL, token)
	return nil
}
