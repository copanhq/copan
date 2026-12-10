// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package jobs runs copan-server's background work on River (Postgres-backed,
// no Redis): scheduling and running external checks, evaluating alert rules,
// delivering notifications, and housekeeping.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"github.com/riverqueue/river/rivertype"

	"github.com/copanhq/copan/internal/server/alerts"
	"github.com/copanhq/copan/internal/server/checks"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/notify"
	"github.com/copanhq/copan/internal/server/outdated"
	"github.com/copanhq/copan/internal/server/secrets"
	"github.com/copanhq/copan/internal/server/vulns"
)

type Deps struct {
	Pool    *pgxpool.Pool
	Checker *checks.Checker
	Rules   []alerts.Rule
	Log     *slog.Logger
	OSV     *vulns.OSV
	EOL     *vulns.EndOfLife
	// Registries for latest package versions (Packagist, npm, PyPI).
	Registry *outdated.Registry
	// Secrets opens the alert channel configs.
	Secrets *secrets.Box

	// Schedules; zero means the production defaults. Tests shorten them.
	ScheduleEvery time.Duration // default 1m
	EvaluateEvery time.Duration // default 30s
	Workers       int           // default 20
	// Due decides whether a check runs on this schedule tick; default checks.Due.
	Due func(c db.Check, now time.Time) bool
}

// ---- job kinds ----

type ScheduleChecksArgs struct{}

func (ScheduleChecksArgs) Kind() string { return "schedule_checks" }

type RunCheckArgs struct {
	CheckID int64 `json:"check_id"`
}

func (RunCheckArgs) Kind() string { return "run_check" }

// One attempt: the next schedule runs the check again anyway. Unique by
// check among *unfinished* jobs, so a slow check never piles up copies of
// itself. River's default unique states include "completed", which would
// block a check from running again until completed jobs are pruned (hours).
func (RunCheckArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{MaxAttempts: 1, UniqueOpts: river.UniqueOpts{
		ByArgs: true,
		ByState: []rivertype.JobState{
			rivertype.JobStateAvailable, rivertype.JobStatePending,
			rivertype.JobStateRunning, rivertype.JobStateScheduled,
		},
	}}
}

type EvaluateAlertsArgs struct{}

func (EvaluateAlertsArgs) Kind() string { return "evaluate_alerts" }

type DeliverArgs struct {
	DeliveryID int64 `json:"delivery_id"`
}

func (DeliverArgs) Kind() string { return "deliver_alert" }

// ~12 attempts with River's exponential backoff span a few hours: enough to
// ride out a Telegram outage, short enough that a stale alert isn't sent days late.
func (DeliverArgs) InsertOpts() river.InsertOpts { return river.InsertOpts{MaxAttempts: 12} }

// VulnSyncArgs: ask OSV about package versions not checked in 24h. Hourly,
// so packages from a deploy are checked within the hour.
type VulnSyncArgs struct{}

func (VulnSyncArgs) Kind() string { return "vulns_sync" }

func (VulnSyncArgs) InsertOpts() river.InsertOpts { return river.InsertOpts{MaxAttempts: 3} }

type EOLSyncArgs struct{}

func (EOLSyncArgs) Kind() string { return "eol_sync" }

func (EOLSyncArgs) InsertOpts() river.InsertOpts { return river.InsertOpts{MaxAttempts: 3} }

// LatestSyncArgs: look up latest releases of direct dependencies not
// looked up in 20h. Hourly, so a new dependency is known within the hour.
type LatestSyncArgs struct{}

func (LatestSyncArgs) Kind() string { return "latest_sync" }

func (LatestSyncArgs) InsertOpts() river.InsertOpts { return river.InsertOpts{MaxAttempts: 3} }

type PruneArgs struct{}

func (PruneArgs) Kind() string { return "prune" }

// ---- client ----

// NewClient builds the River client with every worker and periodic job.
func NewClient(d Deps) (*river.Client[pgx.Tx], error) {
	if d.Log == nil {
		d.Log = slog.Default()
	}
	if d.Checker == nil {
		d.Checker = checks.New()
	}
	if d.Rules == nil {
		d.Rules = alerts.Defaults()
	}
	if d.Due == nil {
		d.Due = checks.Due
	}
	if d.OSV == nil {
		d.OSV = vulns.NewOSV()
	}
	if d.EOL == nil {
		d.EOL = vulns.NewEndOfLife()
	}
	if d.Registry == nil {
		d.Registry = outdated.NewRegistry()
	}
	workers := river.NewWorkers()
	river.AddWorker(workers, &scheduleWorker{d: d})
	river.AddWorker(workers, &runCheckWorker{d: d})
	river.AddWorker(workers, &evaluateWorker{d: d, engine: &alerts.Engine{Pool: d.Pool, Rules: d.Rules, Log: d.Log}})
	river.AddWorker(workers, &deliverWorker{d: d})
	river.AddWorker(workers, &pruneWorker{d: d})
	river.AddWorker(workers, &vulnSyncWorker{d: d})
	river.AddWorker(workers, &eolSyncWorker{d: d})
	river.AddWorker(workers, &latestSyncWorker{d: d})

	every := func(d, def time.Duration) time.Duration {
		if d > 0 {
			return d
		}
		return def
	}
	periodic := func(interval time.Duration, args river.JobArgs) *river.PeriodicJob {
		return river.NewPeriodicJob(river.PeriodicInterval(interval),
			func() (river.JobArgs, *river.InsertOpts) { return args, nil },
			&river.PeriodicJobOpts{RunOnStart: true})
	}
	return river.NewClient(riverpgxv5.New(d.Pool), &river.Config{
		Logger:  quietLogger(d.Log),
		Queues:  map[string]river.QueueConfig{river.QueueDefault: {MaxWorkers: cmpOr(d.Workers, 20)}},
		Workers: workers,
		PeriodicJobs: []*river.PeriodicJob{
			periodic(every(d.ScheduleEvery, time.Minute), ScheduleChecksArgs{}),
			periodic(every(d.EvaluateEvery, 30*time.Second), EvaluateAlertsArgs{}),
			periodic(time.Hour, PruneArgs{}),
			periodic(time.Hour, VulnSyncArgs{}),
			periodic(24*time.Hour, EOLSyncArgs{}),
			periodic(time.Hour, LatestSyncArgs{}),
		},
		FetchPollInterval:           time.Second,
		CompletedJobRetentionPeriod: 6 * time.Hour,
	})
}

// Migrate applies River's own schema migrations (river_job, river_leader, ...).
func Migrate(ctx context.Context, pool *pgxpool.Pool) ([]int, error) {
	m, err := rivermigrate.New(riverpgxv5.New(pool), nil)
	if err != nil {
		return nil, err
	}
	res, err := m.Migrate(ctx, rivermigrate.DirectionUp, nil)
	if err != nil {
		return nil, fmt.Errorf("river migrate: %w", err)
	}
	var vs []int
	for _, v := range res.Versions {
		vs = append(vs, v.Version)
	}
	return vs, nil
}

// Validate fails when River's schema is behind, so serve refuses to start
// instead of failing on the first job.
func Validate(ctx context.Context, pool *pgxpool.Pool) error {
	m, err := rivermigrate.New(riverpgxv5.New(pool), nil)
	if err != nil {
		return err
	}
	res, err := m.Validate(ctx, nil)
	if err != nil {
		return err
	}
	if !res.OK {
		return fmt.Errorf("job queue schema is out of date (%s): run `copan-server migrate` (or serve --migrate)", strings.Join(res.Messages, "; "))
	}
	return nil
}

// ---- workers ----

type scheduleWorker struct {
	river.WorkerDefaults[ScheduleChecksArgs]
	d Deps
}

func (w *scheduleWorker) Work(ctx context.Context, _ *river.Job[ScheduleChecksArgs]) error {
	q := db.New(w.d.Pool)
	if _, err := checks.Sync(ctx, q); err != nil {
		return fmt.Errorf("sync check targets: %w", err)
	}
	all, err := q.ListActiveChecks(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	var due []river.InsertManyParams
	for _, c := range all {
		if w.d.Due(c, now) {
			due = append(due, river.InsertManyParams{Args: RunCheckArgs{CheckID: c.ID}})
		}
	}
	if len(due) == 0 {
		return nil
	}
	_, err = river.ClientFromContext[pgx.Tx](ctx).InsertMany(ctx, due)
	return err
}

type runCheckWorker struct {
	river.WorkerDefaults[RunCheckArgs]
	d Deps
}

func (w *runCheckWorker) Timeout(*river.Job[RunCheckArgs]) time.Duration { return 90 * time.Second }

func (w *runCheckWorker) Work(ctx context.Context, job *river.Job[RunCheckArgs]) error {
	q := db.New(w.d.Pool)
	c, err := q.GetCheck(ctx, job.Args.CheckID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !c.Active {
		return nil
	}
	var r checks.Result
	if c.Type == checks.TypeSSL { // "warn" from the first expiry reminder set in the dashboard
		rem, err := alerts.LoadSSLReminders(ctx, q)
		if err != nil {
			return err
		}
		r = w.d.Checker.SSLWithin(ctx, c.Target, rem.Window())
	} else {
		r = w.d.Checker.Run(ctx, c.Type, c.Target)
	}
	if ctx.Err() != nil {
		return ctx.Err() // shutting down: don't record a bogus failure
	}
	return checks.Store(ctx, q, c, r, time.Now())
}

type evaluateWorker struct {
	river.WorkerDefaults[EvaluateAlertsArgs]
	d      Deps
	engine *alerts.Engine
}

func (w *evaluateWorker) Work(ctx context.Context, _ *river.Job[EvaluateAlertsArgs]) error {
	client := river.ClientFromContext[pgx.Tx](ctx)
	sum, err := w.engine.Evaluate(ctx, func(ctx context.Context, tx pgx.Tx, ids []int64) error {
		params := make([]river.InsertManyParams, len(ids))
		for i, id := range ids {
			params[i] = river.InsertManyParams{Args: DeliverArgs{DeliveryID: id}}
		}
		_, err := client.InsertManyTx(ctx, tx, params)
		return err
	})
	if sum.Opened > 0 || sum.Escalated > 0 || sum.Resolved > 0 {
		w.d.Log.Info("alerts", "opened", sum.Opened, "escalated", sum.Escalated, "resolved", sum.Resolved, "firing", sum.Firing)
	}
	return err
}

type deliverWorker struct {
	river.WorkerDefaults[DeliverArgs]
	d Deps
}

func (w *deliverWorker) Work(ctx context.Context, job *river.Job[DeliverArgs]) error {
	q := db.New(w.d.Pool)
	dl, err := q.GetDelivery(ctx, job.Args.DeliveryID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // alert or channel deleted since
	}
	if err != nil {
		return err
	}
	if dl.Status == "sent" {
		return nil
	}
	fail := func(reason error) error {
		q.MarkDelivery(ctx, db.MarkDeliveryParams{ID: dl.ID, Status: "failed", Error: reason.Error()})
		w.d.Log.Error("alert delivery failed", "delivery_id", dl.ID, "channel_id", dl.ChannelID, "err", reason)
		return river.JobCancel(reason)
	}

	ch, err := q.GetChannel(ctx, dl.ChannelID)
	if err != nil {
		return fail(fmt.Errorf("channel: %w", err))
	}
	if !ch.Enabled {
		return fail(errors.New("channel disabled"))
	}
	a, err := q.GetAlert(ctx, dl.AlertID)
	if err != nil {
		return fail(fmt.Errorf("alert: %w", err))
	}
	c, err := notify.FromStored(w.d.Secrets, ch.Type, ch.Config)
	if err != nil {
		return fail(err) // bad config or wrong key: retrying won't fix it
	}

	err = c.Send(ctx, alerts.MessageFor(a, dl.Event))
	var ra *notify.RetryAfterError
	switch {
	case err == nil:
		now := time.Now()
		return q.MarkDelivery(ctx, db.MarkDeliveryParams{ID: dl.ID, Status: "sent", SentAt: &now})
	case notify.IsPermanent(err):
		return fail(err)
	case errors.As(err, &ra):
		q.MarkDelivery(ctx, db.MarkDeliveryParams{ID: dl.ID, Status: "pending", Error: err.Error()})
		return river.JobSnooze(ra.After)
	case job.Attempt >= job.MaxAttempts:
		return fail(fmt.Errorf("gave up after %d attempts: %w", job.Attempt, err))
	}
	q.MarkDelivery(ctx, db.MarkDeliveryParams{ID: dl.ID, Status: "pending", Error: err.Error()})
	return err // River retries with backoff
}

type pruneWorker struct {
	river.WorkerDefaults[PruneArgs]
	d Deps
}

// Idempotency records older than any agent retry (agent queues keep 7 days).
func (w *pruneWorker) Work(ctx context.Context, _ *river.Job[PruneArgs]) error {
	n, err := db.New(w.d.Pool).PruneEnvelopes(ctx, time.Now().Add(-14*24*time.Hour))
	if n > 0 {
		w.d.Log.Info("pruned ingested envelopes", "rows", n)
	}
	return err
}

type vulnSyncWorker struct {
	river.WorkerDefaults[VulnSyncArgs]
	d Deps
}

func (w *vulnSyncWorker) Timeout(*river.Job[VulnSyncArgs]) time.Duration { return 30 * time.Minute }

func (w *vulnSyncWorker) Work(ctx context.Context, _ *river.Job[VulnSyncArgs]) error {
	r, err := (&vulns.Syncer{Pool: w.d.Pool, OSV: w.d.OSV, Log: w.d.Log}).Sync(ctx)
	if r.Packages > 0 {
		w.d.Log.Info("vulnerabilities synced", "packages", r.Packages, "affected", r.Affected, "advisories_fetched", r.Advisories)
	}
	return err
}

type eolSyncWorker struct {
	river.WorkerDefaults[EOLSyncArgs]
	d Deps
}

func (w *eolSyncWorker) Work(ctx context.Context, _ *river.Job[EOLSyncArgs]) error {
	n, err := vulns.SyncEOL(ctx, w.d.Pool, w.d.EOL, w.d.Log)
	if n > 0 {
		w.d.Log.Info("end-of-life data synced", "products", n)
	}
	return err
}

type latestSyncWorker struct {
	river.WorkerDefaults[LatestSyncArgs]
	d Deps
}

func (w *latestSyncWorker) Timeout(*river.Job[LatestSyncArgs]) time.Duration { return 30 * time.Minute }

func (w *latestSyncWorker) Work(ctx context.Context, _ *river.Job[LatestSyncArgs]) error {
	r, err := (&outdated.Syncer{Pool: w.d.Pool, Registry: w.d.Registry, Log: w.d.Log}).Sync(ctx)
	if r.Checked+r.Failed > 0 {
		w.d.Log.Info("latest package versions synced", "checked", r.Checked, "not_in_registry", r.NotFound, "failed", r.Failed)
	}
	return err
}

// River logs every job at info; keep its warnings and errors only.
func quietLogger(l *slog.Logger) *slog.Logger {
	return slog.New(levelHandler{min: slog.LevelWarn, Handler: l.Handler()})
}

type levelHandler struct {
	min slog.Level
	slog.Handler
}

func (h levelHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= h.min && h.Handler.Enabled(ctx, l)
}

func (h levelHandler) WithAttrs(a []slog.Attr) slog.Handler {
	return levelHandler{h.min, h.Handler.WithAttrs(a)}
}

func (h levelHandler) WithGroup(n string) slog.Handler {
	return levelHandler{h.min, h.Handler.WithGroup(n)}
}

func cmpOr(a, b int) int {
	if a > 0 {
		return a
	}
	return b
}
