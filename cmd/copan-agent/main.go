// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Command copan-agent collects host and site inventory and pushes it to copan-server.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/internal/agent/apphealth"
	"github.com/copanhq/copan/internal/agent/authlog"
	"github.com/copanhq/copan/internal/agent/collect"
	"github.com/copanhq/copan/internal/agent/config"
	"github.com/copanhq/copan/internal/agent/discover"
	"github.com/copanhq/copan/internal/agent/host"
	"github.com/copanhq/copan/internal/agent/metrics"
	"github.com/copanhq/copan/internal/agent/nginxlog"
	"github.com/copanhq/copan/internal/agent/queue"
	"github.com/copanhq/copan/internal/agent/run"
	"github.com/copanhq/copan/internal/agent/sender"
	"github.com/copanhq/copan/internal/agent/update"
)

// Set at build time: go build -ldflags "-X main.version=0.1.0".
var version = "0.1.0-dev"

const (
	exitOK    = 0
	exitFatal = 1
	exitUsage = 2
)

const usage = `copan-agent — Çopan monitoring agent

Usage:
  copan-agent <command> [flags]

Commands:
  scan       print host and site inventory as JSON (read-only, no network)
  metrics    print resource samples as JSON lines (what run sends every 30s)
  run        run the agent: collect and push to the server
  install-update
             install a release the agent staged (root; run by copan-agent-update.service)
  version    print version

Run "copan-agent <command> -h" for command flags.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(execute(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func execute(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	slog.SetDefault(slog.New(slog.NewTextHandler(stderr, nil)))

	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}

	var err error
	switch cmd, rest := args[0], args[1:]; cmd {
	case "scan":
		err = cmdScan(ctx, rest, stdout, stderr)
	case "metrics":
		err = cmdMetrics(ctx, rest, stdout, stderr)
	case "run":
		err = cmdRun(ctx, rest, stderr)
	case "install-update":
		err = cmdInstallUpdate(ctx, rest, stderr)
	case "version", "-v", "--version":
		fmt.Fprintln(stdout, version)
		return exitOK
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "copan-agent: unknown command %q\n\n%s", cmd, usage)
		return exitUsage
	}

	var ue usageError
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.As(err, &ue):
		fmt.Fprintf(stderr, "copan-agent %s: %v\n", ue.cmd, ue.err)
		return exitUsage
	default:
		fmt.Fprintf(stderr, "copan-agent: %v\n", err)
		return exitFatal
	}
}

// ---- scan ----

type scanOptions struct {
	Config     *config.Config
	Root       string // filesystem prefix for every absolute path read
	Pretty     bool
	NoPackages bool
}

func cmdScan(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", config.DefaultPath, "path to agent.yaml (optional for scan)")
	root := flags.String("root", "/", "filesystem root to scan; paths like /etc/nginx are read relative to it")
	pretty := flags.Bool("pretty", false, "indent JSON output")
	noPackages := flags.Bool("no-packages", false, "skip lock-file parsing")
	if err := parseFlags(flags, args); err != nil {
		return err
	}

	cfg, err := config.Load(*configPath)
	switch {
	case errors.Is(err, fs.ErrNotExist) && !flagSet(flags, "config"):
		// The default config path is optional for scan; an explicit --config is not.
		slog.Debug("no config file, using defaults", "path", *configPath)
		cfg = config.Default()
	case err != nil:
		return fmt.Errorf("load config: %w", err)
	}

	return scan(ctx, stdout, scanOptions{
		Config:     cfg,
		Root:       *root,
		Pretty:     *pretty,
		NoPackages: *noPackages,
	})
}

type scanReport struct {
	AgentVersion string          `json:"agent_version"`
	ScannedAt    time.Time       `json:"scanned_at"`
	Root         string          `json:"root,omitempty"` // only when not "/"
	Host         host.Host       `json:"host"`
	Sites        []discover.Site `json:"sites"`
	Warnings     []string        `json:"warnings"`
}

func scan(ctx context.Context, stdout io.Writer, opts scanOptions) error {
	if fi, err := os.Stat(opts.Root); err != nil || !fi.IsDir() {
		return usageError{cmd: "scan", err: fmt.Errorf("--root %s is not a directory", opts.Root)}
	}
	// os.DirFS, not os.Root: release dirs are often absolute symlinks
	// (current -> /var/www/app/releases/N), and os.Root rejects those even at "/".
	fsys := os.DirFS(opts.Root)

	// With --root the files describe another machine: don't mix in this one's
	// kernel, CPU, mounts and services.
	live := opts.Root == "/"
	h, err := host.New(fsys, host.Options{
		Live:   live,
		Watch:  opts.Config.Services.Watch,
		Ignore: opts.Config.Services.Ignore,
	}).Host(ctx)
	if err != nil {
		return err
	}
	if !live {
		h.Warnings = append(h.Warnings, "--root is set: only identity files were read; kernel, CPU, memory, mounts, addresses and services are not collected")
	}

	res, err := discover.Discover(fsys, discover.Options{
		Overrides: opts.Config.Sites,
		Packages:  !opts.NoPackages,
	})
	if err != nil {
		return err
	}
	nginxlog.Annotate(fsys, &res)

	report := scanReport{
		AgentVersion: version,
		ScannedAt:    time.Now().UTC().Truncate(time.Second),
		Host:         h,
		Sites:        res.Sites,
		Warnings:     res.Warnings,
	}
	if opts.Root != "/" {
		report.Root = opts.Root
	}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false) // keep "->" and "<" readable in warnings
	if opts.Pretty {
		enc.SetIndent("", "  ")
	}
	return enc.Encode(report)
}

// ---- metrics ----

func cmdMetrics(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("metrics", flag.ContinueOnError)
	flags.SetOutput(stderr)
	every := flags.Duration("interval", 5*time.Second, "time between samples")
	count := flags.Int("count", 3, "number of samples; 0 = until interrupted")
	pretty := flags.Bool("pretty", false, "indent JSON output")
	if err := parseFlags(flags, args); err != nil {
		return err
	}
	if *every <= 0 || *count < 0 {
		return usageError{cmd: "metrics", err: errors.New("--interval must be > 0 and --count >= 0")}
	}

	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	if *pretty {
		enc.SetIndent("", "  ")
	}
	// The first sample has no rates (CPU %, network bytes/s): they need a previous one.
	c := metrics.New()
	tick := time.NewTicker(*every)
	defer tick.Stop()
	for i := 0; *count == 0 || i < *count; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-tick.C:
			}
		}
		s, err := c.Sample(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil // Ctrl-C
			}
			return err
		}
		if err := enc.Encode(s); err != nil {
			return err
		}
	}
	return nil
}

// ---- run ----

func cmdRun(ctx context.Context, args []string, stderr io.Writer) error {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", config.DefaultPath, "path to agent.yaml")
	if err := parseFlags(flags, args); err != nil {
		return err
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	if err := cfg.ValidateForRun(); err != nil {
		return fmt.Errorf("%s: %w", *configPath, err)
	}

	return runAgent(ctx, cfg, slog.Default())
}

// runAgent collects into the disk queue and delivers it to the server until
// ctx is done (SIGINT/SIGTERM), then flushes for up to 10s.
func runAgent(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	fsys := os.DirFS("/")

	// Fail fast on what an operator must fix: queue dir, token file.
	q, err := queue.Open(cfg.QueueDir, queue.Options{})
	if err != nil {
		return err
	}
	client, err := sender.NewClient(sender.ClientOptions{
		ServerURL: cfg.ServerURL,
		TokenFile: cfg.TokenFile,
		Version:   version,
	})
	if err != nil {
		return err
	}

	hostCol := host.New(fsys, host.Options{
		Live:   true,
		Watch:  cfg.Services.Watch,
		Ignore: cfg.Services.Ignore,
	})
	// Identity for Register and ReportRequest. Files only: fast, no systemctl;
	// the host collector's first run sends the full snapshot right after.
	id, err := host.New(fsys, host.Options{}).Host(ctx)
	if err != nil {
		return err
	}
	if id.MachineID == "" || id.Hostname == "" {
		// No /etc/machine-id (macOS, some containers): ask the live system.
		if live, err := hostCol.Host(ctx); err == nil {
			id.MachineID = cmp.Or(id.MachineID, live.MachineID)
			id.Hostname = cmp.Or(id.Hostname, live.Hostname)
		}
	}

	stager := newStager(cfg, log)
	instr := make(chan *agentv1.Instructions, 1)
	snd := sender.New(sender.Options{
		Client:       client,
		Queue:        q,
		MachineID:    id.MachineID,
		Hostname:     id.Hostname,
		Log:          log,
		Instructions: instr,
		UpdateStatus: stager.Status,
		Reported:     stager.Reported,
	})

	st := q.Stats()
	log.Info("copan-agent starting", "version", version, "server", cfg.ServerURL,
		"hostname", id.Hostname, "machine_id", id.MachineID,
		"queue", cfg.QueueDir, "queued", st.Len, "queued_bytes", st.Bytes)

	collectors := []collect.Collector{
		metrics.New(),
		hostCol,
		&run.Inventory{FS: fsys, Overrides: cfg.Sites}, // re-scans within 5 min of a deploy
	}
	if p := apphealth.New(cfg.Sites, version); p != nil { // sites with a health_url
		collectors = append(collectors, p)
	}
	// Tails every nginx log; offsets and open minutes in /var/lib/copan. With
	// the queue half full (server unreachable) it stops reading: the log
	// files hold the backlog better than the queue's drop policy.
	collectors = append(collectors, &nginxlog.Collector{FS: fsys, Log: log,
		Paused: func() bool { return q.Stats().Bytes > queue.DefaultMaxBytes/2 }})
	// Auth and authpriv entries of the systemd journal (auth.log without
	// rsyslog); the journal cursor in /var/lib/copan. Needs the
	// systemd-journal (or adm) group.
	collectors = append(collectors, &authlog.Collector{Log: log,
		Paused: func() bool { return q.Stats().Bytes > queue.DefaultMaxBytes/2 }})
	a := &run.Agent{
		Collectors:   collectors,
		Queue:        q,
		Sender:       snd,
		Instructions: instr,
		Log:          log,
	}
	if stager.Enabled() {
		a.Updater = stager
	}
	err = a.Run(ctx)

	st = q.Stats()
	log.Info("copan-agent stopped", "queued", st.Len, "dropped", st.Dropped)
	return err
}

// newStager sets up self-update with the keys this host trusts
// (/etc/copan/release-keys, else the compiled-in official keys). Without any
// it stays off (Status is nil, offers are ignored) but still leaves the health
// marker, so a root installer waiting on this binary can tell it works.
func newStager(cfg *config.Config, log *slog.Logger) *update.Stager {
	keys, fromFile, err := update.LoadKeys(update.DefaultKeysFile, true)
	switch {
	case err != nil:
		log.Error("self-update disabled: cannot load release keys", "err", err)
	case len(keys) == 0 && fromFile:
		log.Info("self-update disabled by " + update.DefaultKeysFile + "; upgrade with install.sh")
	case len(keys) == 0:
		log.Info("self-update disabled: this build has no release keys; upgrade with install.sh")
	}
	return &update.Stager{
		Dir:       update.DefaultDir,
		ServerURL: cfg.ServerURL,
		Version:   version,
		Keys:      keys,
		Log:       log,
	}
}

// ---- install-update ----

func cmdInstallUpdate(ctx context.Context, args []string, stderr io.Writer) error {
	flags := flag.NewFlagSet("install-update", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("dir", update.DefaultDir, "update directory the agent stages releases in")
	bin := flags.String("bin", "", "installed binary to replace (default: this executable)")
	service := flags.String("service", "copan-agent.service", "systemd unit to restart")
	timeout := flags.Duration("timeout", update.DefaultHealthTimeout, "how long the new agent has to report before rolling back")
	keysFile := flags.String("keys-file", update.DefaultKeysFile, "trusted release keys; when missing, the keys compiled into this binary")
	if err := parseFlags(flags, args); err != nil {
		return err
	}
	if *bin == "" {
		exe, err := os.Executable()
		if err == nil {
			exe, err = filepath.EvalSymlinks(exe)
		}
		if err != nil {
			return fmt.Errorf("locate this binary: %w (pass --bin)", err)
		}
		*bin = exe
	}
	// Strict: the file must be root's alone, or the copan user could trust
	// its own key and have root install anything.
	keys, _, err := update.LoadKeys(*keysFile, true)
	if err != nil {
		return err
	}
	in := &update.Installer{
		Dir:     *dir,
		Bin:     *bin,
		Version: version,
		Keys:    keys,
		Timeout: *timeout,
		Log:     slog.Default(),
		Restart: func(ctx context.Context) error {
			ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			out, err := exec.CommandContext(ctx, "systemctl", "restart", *service).CombinedOutput()
			if err != nil {
				return fmt.Errorf("systemctl restart %s: %w: %s", *service, err, out)
			}
			return nil
		},
	}
	err = in.Run(ctx)
	if errors.Is(err, update.ErrNothingStaged) {
		slog.Info("nothing staged", "dir", *dir)
		return nil
	}
	return err
}

// ---- helpers ----

type usageError struct {
	cmd string
	err error
}

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

// parseFlags rejects stray positional args, which usually mean a typo.
// The flag package has already printed the error and usage for bad flags.
func parseFlags(flags *flag.FlagSet, args []string) error {
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{cmd: flags.Name(), err: err}
	}
	if flags.NArg() > 0 {
		return usageError{cmd: flags.Name(), err: fmt.Errorf("unexpected arguments: %v", flags.Args())}
	}
	return nil
}

func flagSet(flags *flag.FlagSet, name string) bool {
	found := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}
