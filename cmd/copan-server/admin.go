// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/notify"
	"github.com/copanhq/copan/internal/server/secrets"
)

const channelUsage = `Usage:
  copan-server channel add --name NAME --type TYPE --config JSON [--min-severity warning|critical]
  copan-server channel list
  copan-server channel test --name NAME
  copan-server channel enable|disable|remove --name NAME
  copan-server channel types
`

// cmdChannel manages alert_channels. The dashboard will call the same
// notify.New validation; this is the admin interface until it exists.
func cmdChannel(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, channelUsage)
		return errors.New("channel: missing subcommand")
	}
	sub, rest := args[0], args[1:]
	if sub == "types" {
		for _, t := range notify.Types() {
			fmt.Fprintf(stdout, "%s\n  example config: %s\n", t, notify.ExampleConfig(t))
		}
		return nil
	}

	flags := flag.NewFlagSet("channel "+sub, flag.ContinueOnError)
	flags.SetOutput(stderr)
	name := flags.String("name", "", "channel name")
	typ := flags.String("type", "", "channel type: "+strings.Join(notify.Types(), ", "))
	config := flags.String("config", "", "channel config as JSON (see: channel types)")
	minSev := flags.String("min-severity", notify.SeverityWarning, "lowest severity sent: warning or critical")
	if err := flags.Parse(rest); err != nil {
		return err
	}
	_, pool, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	q := db.New(pool)
	// Only add and test touch channel secrets; the rest work without a key.
	box := func() (*secrets.Box, error) {
		b, _, _, err := secrets.Load(os.Getenv, secrets.DefaultFile, false)
		return b, err
	}

	needName := func() error {
		if *name == "" {
			return fmt.Errorf("channel %s: --name is required", sub)
		}
		return nil
	}

	switch sub {
	case "add":
		if err := needName(); err != nil {
			return err
		}
		if *minSev != notify.SeverityWarning && *minSev != notify.SeverityCritical {
			return errors.New("channel add: --min-severity must be warning or critical")
		}
		if !json.Valid([]byte(*config)) {
			return errors.New("channel add: --config must be valid JSON")
		}
		if _, err := notify.New(*typ, json.RawMessage(*config)); err != nil {
			return fmt.Errorf("channel add: %w", err)
		}
		b, err := box()
		if err != nil {
			return fmt.Errorf("channel add: %w", err)
		}
		sealed, err := b.Seal(secrets.ChannelConfig, json.RawMessage(*config))
		if err != nil {
			return fmt.Errorf("channel add: %w", err)
		}
		ch, err := q.CreateChannel(ctx, db.CreateChannelParams{Name: *name, Type: *typ, Config: sealed, MinSeverity: *minSev})
		if err != nil {
			return fmt.Errorf("channel add: %w", err)
		}
		fmt.Fprintf(stdout, "added channel %q (%s, %s and above). Try it: copan-server channel test --name %s\n", ch.Name, ch.Type, ch.MinSeverity, ch.Name)
		return nil

	case "list":
		chans, err := q.ListChannels(ctx)
		if err != nil {
			return err
		}
		if len(chans) == 0 {
			fmt.Fprintln(stdout, "no channels: alerts are recorded but not sent. Add one: copan-server channel add …")
			return nil
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tTYPE\tENABLED\tMIN SEVERITY\tCREATED")
		for _, c := range chans {
			fmt.Fprintf(tw, "%s\t%s\t%v\t%s\t%s\n", c.Name, c.Type, c.Enabled, c.MinSeverity, c.CreatedAt.UTC().Format("2006-01-02"))
		}
		return tw.Flush() // config is not printed: it holds secrets (bot tokens)

	case "test":
		if err := needName(); err != nil {
			return err
		}
		ch, err := q.GetChannelByName(ctx, *name)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("channel %q not found", *name)
		}
		if err != nil {
			return err
		}
		b, err := box()
		if err != nil {
			return fmt.Errorf("channel test: %w", err)
		}
		c, err := notify.FromStored(b, ch.Type, ch.Config)
		if err != nil {
			return fmt.Errorf("channel %q: %w", *name, err)
		}
		tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := c.Send(tctx, notify.Message{Event: notify.EventTest, Detail: "If you can read this, alerts from Çopan reach this channel."}); err != nil {
			return fmt.Errorf("channel %q: %w", *name, err)
		}
		fmt.Fprintf(stdout, "sent a test message to %q\n", *name)
		return nil

	case "enable", "disable":
		if err := needName(); err != nil {
			return err
		}
		n, err := q.SetChannelEnabled(ctx, db.SetChannelEnabledParams{Name: *name, Enabled: sub == "enable"})
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("channel %q not found", *name)
		}
		fmt.Fprintf(stdout, "channel %q %sd\n", *name, sub)
		return nil

	case "remove":
		if err := needName(); err != nil {
			return err
		}
		n, err := q.DeleteChannel(ctx, *name)
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("channel %q not found", *name)
		}
		fmt.Fprintf(stdout, "removed channel %q\n", *name)
		return nil
	}
	fmt.Fprint(stderr, channelUsage)
	return fmt.Errorf("channel: unknown subcommand %q", sub)
}

func cmdAlerts(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("alerts", flag.ContinueOnError)
	flags.SetOutput(stderr)
	all := flags.Bool("all", false, "include resolved alerts (latest 50)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	_, pool, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	q := db.New(pool)

	var list []db.Alert
	if *all {
		list, err = q.ListRecentAlerts(ctx, 50)
	} else {
		list, err = q.ListOpenAlerts(ctx)
	}
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "no open alerts")
		return nil
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATE\tSEVERITY\tOPENED (UTC)\tTITLE\tDETAIL\tDELIVERIES")
	for _, a := range list {
		dels, _ := q.ListDeliveries(ctx, a.ID)
		var ds []string
		for _, d := range dels {
			ds = append(ds, d.Event+":"+d.Status)
		}
		detail := strings.Join(strings.Fields(strings.ReplaceAll(a.Detail, "\n", " · ")), " ")
		if r := []rune(detail); len(r) > 100 {
			detail = string(r[:99]) + "…"
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", a.ID, a.State, a.Severity, a.OpenedAt.UTC().Format("01-02 15:04"), a.Title, detail, strings.Join(ds, " "))
	}
	return tw.Flush()
}

func cmdChecks(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("checks", flag.ContinueOnError)
	flags.SetOutput(stderr)
	if err := flags.Parse(args); err != nil {
		return err
	}
	_, pool, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	list, err := db.New(pool).ListActiveChecks(ctx)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "no checks yet: they appear once agents report sites with public domains")
		return nil
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TYPE\tTARGET\tSTATUS\tCHECKED (UTC)\tRESULT")
	for _, c := range list {
		when := "never"
		if c.CheckedAt != nil {
			when = c.CheckedAt.UTC().Format("01-02 15:04:05")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", c.Type, c.Target, c.Status, when, c.Message)
	}
	return tw.Flush()
}
