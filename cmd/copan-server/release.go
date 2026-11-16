// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/copanhq/copan/internal/agent/update"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/rollout"
)

// cmdRelease publishes signed agent releases for the self-update rollout.
// Signing happens elsewhere (copan-release sign): this server never sees the
// private key.
func cmdRelease(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("release: add or list (docs/agent-updates.md)")
	}
	switch args[0] {
	case "add":
		return releaseAdd(ctx, args[1:], stdout, stderr)
	case "list":
		return releaseList(ctx, stdout)
	default:
		return fmt.Errorf("release: unknown subcommand %q (add, list)", args[0])
	}
}

func releaseAdd(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("release add", flag.ContinueOnError)
	flags.SetOutput(stderr)
	latest := flags.Bool("latest", false, "also serve it as /download/copan-agent-linux-<arch> for install.sh")
	pubs := flags.String("pub", "", "release public keys, comma-separated base64 (default: the keys compiled into this build)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() == 0 {
		return errors.New("release add: name the signed binaries, e.g. dist/copan-agent-linux-amd64 dist/copan-agent-linux-arm64")
	}
	keys, err := update.Keys()
	if *pubs != "" {
		keys, err = update.ParseKeys(*pubs)
	}
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return errors.New("release add: this build has no release keys to check signatures with; pass --pub")
	}
	e, pool, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	rels, err := rollout.AddRelease(ctx, pool, rollout.AddOptions{DownloadDir: e.downloadDir, Keys: keys, Latest: *latest}, flags.Args())
	for _, r := range rels {
		fmt.Fprintf(stdout, "added %s %s (%d bytes, sha256 %s)\n", r.Version, r.Arch, r.Size, r.SHA256)
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Roll it out from the dashboard: Settings → Agent updates.")
	return nil
}

func releaseList(ctx context.Context, stdout io.Writer) error {
	_, pool, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	q := db.New(pool)
	rels, err := q.ListAgentReleases(ctx)
	if err != nil {
		return err
	}
	ro, err := q.GetRollout(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "VERSION\tARCH\tSIZE\tADDED\tSHA256")
	for _, r := range rels {
		mark := ""
		if r.Version == ro.TargetVersion {
			mark = " (target)"
		}
		fmt.Fprintf(tw, "%s%s\t%s\t%d\t%s\t%s\n", r.Version, mark, r.Arch, r.Size, r.CreatedAt.Format("2006-01-02 15:04"), r.Sha256)
	}
	return tw.Flush()
}
