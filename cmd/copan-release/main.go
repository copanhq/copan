// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Command copan-release publishes copan-agent as a Debian package in a signed
// apt repository, which copan-server serves at /apt. It runs on the release
// machine, never on copan-server: that one has no signing key, so it can't
// give the fleet a package of its own (docs/agent-releases.md).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const usage = `copan-release — publish copan-agent to the apt repository

Usage:
  copan-release publish [flags] VERSION   build, package, sign, add to canary, upload
  copan-release promote [flags] VERSION   put a version from canary into stable, upload
  copan-release push [flags]              upload the repository again
  copan-release list [flags]              show the versions in each channel

Flags (or environment):
  -repo DIR       the repository on this machine ($COPAN_APT_REPO; default ~/copan-apt)
  -key FPR,...    fingerprint of the gpg key to sign with ($COPAN_APT_KEY); servers
                  trust every key listed, the first one signs
  -remote DEST    where rsync uploads it, e.g. monitor.company.tm:/srv/copan-apt
                  ($COPAN_APT_REMOTE; empty: don't upload)
  -channel NAME   publish: canary (default) or stable
  -skip-tests     publish: don't run the agent's tests first
  -allow-dirty    publish: build with uncommitted changes
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(os.Stderr, "copan-release: %v\n", err)
		}
		os.Exit(1)
	}
}

var fingerprintRe = regexp.MustCompile(`^[0-9A-F]{40}$`)

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return errors.New("no command")
	}
	cmd := args[0]
	if cmd == "help" || cmd == "-h" || cmd == "--help" {
		fmt.Fprint(stdout, usage)
		return nil
	}
	if !slices.Contains([]string{"publish", "promote", "push", "list"}, cmd) {
		fmt.Fprint(stderr, usage)
		return fmt.Errorf("unknown command %q", cmd)
	}

	flags := flag.NewFlagSet(cmd, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { fmt.Fprint(stderr, usage) }
	dir := flags.String("repo", os.Getenv("COPAN_APT_REPO"), "")
	key := flags.String("key", os.Getenv("COPAN_APT_KEY"), "")
	remote := flags.String("remote", os.Getenv("COPAN_APT_REMOTE"), "")
	channel, skipTests, allowDirty := new(string), new(bool), new(bool)
	if cmd == "publish" {
		channel = flags.String("channel", "canary", "")
		skipTests = flags.Bool("skip-tests", false, "")
		allowDirty = flags.Bool("allow-dirty", false, "")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		*dir = filepath.Join(home, "copan-apt")
	}
	r := &repo{dir: *dir, now: time.Now}

	var version string
	if cmd == "publish" || cmd == "promote" {
		if flags.NArg() != 1 {
			return fmt.Errorf("%s: one version is required, after the flags", cmd)
		}
		var err error
		if version, err = parseVersion(flags.Arg(0)); err != nil {
			return err
		}
		var keys []string
		for k := range strings.SplitSeq(*key, ",") {
			if k = strings.ToUpper(strings.Join(strings.Fields(k), "")); k == "" {
				continue
			}
			// A short id or an email could match somebody else's key.
			if !fingerprintRe.MatchString(k) {
				return fmt.Errorf("-key %q: want a full 40 character fingerprint (gpg --list-secret-keys)", k)
			}
			keys = append(keys, k)
		}
		if len(keys) == 0 {
			return errors.New("no signing key: set COPAN_APT_KEY or pass -key (docs/agent-releases.md)")
		}
		r.sign = gpgSigner{keys}
	} else if flags.NArg() != 0 {
		return fmt.Errorf("%s takes no arguments", cmd)
	}

	switch cmd {
	case "list":
		return list(r, stdout)
	case "publish":
		if !slices.Contains(channels, *channel) {
			return fmt.Errorf("-channel %q: want %s", *channel, strings.Join(channels, " or "))
		}
		if err := r.checkNewer(version); err != nil { // before the slow part
			return err
		}
		bins, err := buildAgents(ctx, version, *skipTests, *allowDirty, stdout, stderr)
		if err != nil {
			return err
		}
		if err := r.add(ctx, *channel, version, bins); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s is in %s\n", version, *channel)
	case "promote":
		if err := r.promote(ctx, version); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s is in stable\n", version)
	case "push":
		if *remote == "" {
			return errors.New("push: set COPAN_APT_REMOTE or pass -remote")
		}
	}
	if *remote == "" {
		fmt.Fprintf(stdout, "not uploaded (no -remote); the repository is %s\n", r.dir)
		return nil
	}
	fmt.Fprintf(stdout, "uploading to %s\n", *remote)
	if err := r.push(ctx, *remote, stdout); err != nil {
		return fmt.Errorf("%w (retry with: copan-release push)", err)
	}
	fmt.Fprintln(stdout, "uploaded; servers upgrade within the next hour or two")
	return nil
}

func list(r *repo, stdout io.Writer) error {
	for _, ch := range channels {
		vs, err := r.versions(ch)
		if err != nil {
			return err
		}
		if len(vs) == 0 {
			vs = []string{"(empty)"}
		}
		fmt.Fprintf(stdout, "%-7s %s\n", ch, strings.Join(vs, " "))
	}
	return nil
}

// buildAgents tests and cross-compiles the agent from the current checkout.
func buildAgents(ctx context.Context, version string, skipTests, allowDirty bool, stdout, stderr io.Writer) (map[string][]byte, error) {
	mod, err := exec.CommandContext(ctx, "go", "env", "GOMOD").Output()
	if err != nil {
		return nil, fmt.Errorf("go env GOMOD: %w", err)
	}
	root := filepath.Dir(strings.TrimSpace(string(mod)))
	if _, err := os.Stat(filepath.Join(root, "cmd", "copan-agent")); err != nil {
		return nil, errors.New("run this in a copan checkout")
	}
	command := func(env []string, name string, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = root, append(os.Environ(), env...), stdout, stderr
		return cmd
	}
	if !allowDirty {
		cmd := command(nil, "git", "status", "--porcelain")
		cmd.Stdout = nil
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("git status: %w", err)
		}
		if len(out) > 0 {
			return nil, errors.New("uncommitted changes: commit them, or pass -allow-dirty")
		}
	}
	if !skipTests {
		fmt.Fprintln(stdout, "testing the agent")
		if err := command(nil, "go", "test", "./cmd/copan-agent/...", "./internal/agent/...").Run(); err != nil {
			return nil, fmt.Errorf("tests: %w", err)
		}
	}
	tmp, err := os.MkdirTemp("", "copan-release-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	bins := map[string][]byte{}
	for _, arch := range arches {
		fmt.Fprintf(stdout, "building %s %s\n", version, arch)
		out := filepath.Join(tmp, arch)
		if err := command([]string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=" + arch},
			"go", "build", "-trimpath", "-ldflags", "-s -w -X main.version="+version, "-o", out, "./cmd/copan-agent").Run(); err != nil {
			return nil, fmt.Errorf("build %s: %w", arch, err)
		}
		if bins[arch], err = os.ReadFile(out); err != nil {
			return nil, err
		}
	}
	return bins, nil
}
