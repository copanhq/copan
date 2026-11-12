// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/scope"
	"github.com/copanhq/copan/internal/server/vulns"
)

// cmdVulns: the fleet vulnerability view, until the dashboard has one.
func cmdVulns(ctx context.Context, args []string, stdout, stderr io.Writer, log *slog.Logger) error {
	if len(args) > 0 && args[0] == "sync" {
		_, pool, err := open(ctx)
		if err != nil {
			return err
		}
		defer pool.Close()
		start := time.Now()
		r, err := (&vulns.Syncer{Pool: pool, OSV: vulns.NewOSV(), Log: log, Recheck: time.Nanosecond}).Sync(ctx)
		fmt.Fprintf(stdout, "asked OSV about %d package versions in %s: %d affected, %d advisories fetched\n",
			r.Packages, time.Since(start).Round(time.Second), r.Affected, r.Advisories)
		return err
	}
	flags := flag.NewFlagSet("vulns", flag.ContinueOnError)
	flags.SetOutput(stderr)
	minSev := flags.String("severity", "high", "lowest severity shown: critical, high, medium, low, unknown")
	all := flags.Bool("all-deps", false, "include transitive and dev dependencies (default: direct, non-dev)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	order := []string{vulns.SeverityCritical, vulns.SeverityHigh, vulns.SeverityMedium, vulns.SeverityLow, vulns.SeverityUnknown}
	cut := -1
	for i, s := range order {
		if s == *minSev {
			cut = i
		}
	}
	if cut < 0 {
		return fmt.Errorf("vulns: --severity must be one of %s", strings.Join(order, ", "))
	}

	_, pool, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	groups, err := vulns.FleetVulns(ctx, db.New(pool), vulns.FleetFilter{Scope: scope.All(), Severities: order[:cut+1], DirectOnly: !*all, IncludeDev: *all})
	if err != nil {
		return err
	}
	if len(groups) == 0 {
		fmt.Fprintf(stdout, "no %s+ vulnerabilities in %s dependencies of live sites\n", *minSev, map[bool]string{true: "any", false: "direct"}[*all])
		return nil
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tSCORE\tVULNERABILITY\tPACKAGE\tFIXED IN\tSITES\tSUMMARY")
	for _, g := range groups {
		score := ""
		if g.HasScore {
			score = fmt.Sprintf("%.1f", g.Score)
		}
		var sites, fixed, pkgs []string
		for _, a := range g.Sites {
			sites = appendUniq(sites, a.Site)
			fixed = appendUniq(fixed, a.FixedIn...)
			pkgs = appendUniq(pkgs, a.Package+"@"+a.Version)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", g.Severity, score, g.Display, strings.Join(pkgs, " "),
			strings.Join(fixed, " "), strings.Join(sites, ", "), truncate(g.Summary, 70))
	}
	return tw.Flush()
}

func cmdEOL(ctx context.Context, args []string, stdout, stderr io.Writer, log *slog.Logger) error {
	_, pool, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	if len(args) > 0 && args[0] == "sync" {
		n, err := vulns.SyncEOL(ctx, pool, vulns.NewEndOfLife(), log)
		fmt.Fprintf(stdout, "refreshed end-of-life data for %d products\n", n)
		return err
	}
	flags := flag.NewFlagSet("eol", flag.ContinueOnError)
	flags.SetOutput(stderr)
	all := flags.Bool("all", false, "include supported versions (default: ended, ending soon and unknown)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	fleet, err := vulns.FleetEOL(ctx, db.New(pool), scope.All(), time.Now())
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SERVER\tSITE / OS\tCOMPONENT\tSTATUS\tEND OF LIFE\tLATEST")
	rows := 0
	for _, e := range fleet {
		for _, s := range e.Statuses {
			if !*all && s.Status == vulns.EOLSupported {
				continue
			}
			eol := ""
			if s.EOLFrom != nil {
				eol = s.EOLFrom.Format(time.DateOnly)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", e.ServerName, e.Site, s.Product.Label+" "+s.Version, s.Status, eol, s.Latest)
			rows++
		}
	}
	if rows == 0 {
		fmt.Fprintln(stdout, "nothing end-of-life or ending soon (run `copan-server eol sync` if this is a fresh install)")
		return nil
	}
	return tw.Flush()
}

func cmdPackages(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("packages", flag.ContinueOnError)
	flags.SetOutput(stderr)
	name := flags.String("name", "", "package name, e.g. laravel/framework, next, django (required)")
	eco := flags.String("ecosystem", "", "composer, npm or pypi (default: any)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return fmt.Errorf("packages: --name is required")
	}
	_, pool, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	rows, err := db.New(pool).PackageUsage(ctx, db.PackageUsageParams{Name: *name, Ecosystem: *eco, AllSites: true, SiteIds: []int64{}})
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		fmt.Fprintf(stdout, "%s is not used by any live site\n", *name)
		return nil
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "VERSION\tECOSYSTEM\tSERVER\tSITE\tDEPENDENCY\tVULNS")
	for _, r := range rows {
		kind := "transitive"
		if r.Direct {
			kind = "direct"
		}
		if r.Dev {
			kind += ", dev"
		}
		site := r.Path
		if len(r.Domains) > 0 {
			site = r.Domains[0]
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\n", r.Version, r.Ecosystem, r.ServerName, site, kind, r.Vulns)
	}
	return tw.Flush()
}

func appendUniq(dst []string, vals ...string) []string {
	for _, v := range vals {
		found := false
		for _, d := range dst {
			if d == v {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, v)
		}
	}
	return dst
}

func truncate(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
