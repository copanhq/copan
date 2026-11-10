// Command copan-agent collects host and site inventory and pushes it to copan-server.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/copanhq/copan/internal/agent/config"
	"github.com/copanhq/copan/internal/agent/discover"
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
  scan       discover sites and print inventory as JSON (read-only, no network)
  run        run the agent: collect and push to the server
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
	case "run":
		err = cmdRun(ctx, rest, stderr)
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
	Sites        []discover.Site `json:"sites"`
	Warnings     []string        `json:"warnings"`
}

func scan(_ context.Context, stdout io.Writer, opts scanOptions) error {
	if fi, err := os.Stat(opts.Root); err != nil || !fi.IsDir() {
		return usageError{cmd: "scan", err: fmt.Errorf("--root %s is not a directory", opts.Root)}
	}
	// os.DirFS, not os.Root: release dirs are often absolute symlinks
	// (current -> /var/www/app/releases/N), and os.Root rejects those even at "/".
	res, err := discover.Discover(os.DirFS(opts.Root), discover.Options{
		Overrides: opts.Config.Sites,
		Packages:  !opts.NoPackages,
	})
	if err != nil {
		return err
	}

	report := scanReport{
		AgentVersion: version,
		ScannedAt:    time.Now().UTC().Truncate(time.Second),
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

	return run(ctx, cfg)
}

func run(ctx context.Context, cfg *config.Config) error {
	// TODO: collectors loop, disk buffer, push to cfg.ServerURL; return on ctx.Done().
	return nil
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
