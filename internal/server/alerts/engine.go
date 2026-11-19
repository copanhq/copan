// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package alerts

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/notify"
)

// Enqueue schedules deliveries for sending, in the same transaction that
// created them: an alert is never opened without its notifications queued.
type Enqueue func(ctx context.Context, tx pgx.Tx, deliveryIDs []int64) error

type Engine struct {
	Pool  *pgxpool.Pool
	Rules []Rule
	Log   *slog.Logger
	Now   func() time.Time
}

// Summary of one evaluation, for logs and tests.
type Summary struct {
	Opened, Escalated, Resolved, Firing int
	Failed                              []string // rules that errored; their alerts are left as they are
}

// Evaluate runs every rule and reconciles open alerts with what they found.
// A failing rule is skipped, not treated as "all clear": an outage of the
// metrics query must not resolve every disk alert.
func (e *Engine) Evaluate(ctx context.Context, enqueue Enqueue) (Summary, error) {
	now := time.Now()
	if e.Now != nil {
		now = e.Now()
	}
	log := e.Log
	if log == nil {
		log = slog.Default()
	}
	q := db.New(e.Pool)

	var sum Summary
	for _, r := range e.Rules {
		findings, err := r.Evaluate(ctx, q, now)
		if err == nil {
			err = e.reconcile(ctx, r.Name(), findings, now, enqueue, &sum)
		}
		if err != nil {
			if ctx.Err() != nil {
				return sum, ctx.Err()
			}
			log.Error("alert rule failed; its alerts are unchanged", "rule", r.Name(), "err", err)
			sum.Failed = append(sum.Failed, r.Name())
		}
	}
	return sum, nil
}

func (e *Engine) reconcile(ctx context.Context, rule string, findings []Finding, now time.Time, enqueue Enqueue, sum *Summary) error {
	return db.InTx(ctx, e.Pool, func(q *db.Queries, tx pgx.Tx) error {
		open, err := q.ListOpenAlertsForRule(ctx, rule)
		if err != nil {
			return err
		}
		bySubject := make(map[string]db.Alert, len(open))
		for _, a := range open {
			bySubject[a.Subject] = a
		}

		var deliveries []int64
		seen := map[string]bool{}
		for _, f := range findings {
			if seen[f.Subject] {
				continue
			}
			seen[f.Subject] = true
			sum.Firing++

			if a, ok := bySubject[f.Subject]; ok {
				if int(a.Stage) < f.Stage {
					up, err := q.EscalateAlert(ctx, db.EscalateAlertParams{
						ID: a.ID, At: now, Title: f.Title, Detail: f.Detail, Severity: f.Severity, Stage: int16(f.Stage),
					})
					switch {
					case err == nil:
						sum.Escalated++
						ids, err := createDeliveries(ctx, q, up, notify.EventEscalated)
						if err != nil {
							return err
						}
						deliveries = append(deliveries, ids...)
						continue
					case !errors.Is(err, pgx.ErrNoRows): // no row: raised concurrently, just refresh it
						return err
					}
				}
				if err := q.TouchAlert(ctx, db.TouchAlertParams{ID: a.ID, At: now, Title: f.Title, Detail: f.Detail, Severity: f.Severity}); err != nil {
					return err
				}
				continue
			}
			a, err := q.OpenAlert(ctx, db.OpenAlertParams{
				Rule: rule, Subject: f.Subject, Severity: f.Severity, Stage: int16(f.Stage), Title: f.Title, Detail: f.Detail,
				ServerID: pgtype.Int8{Int64: f.ServerID, Valid: f.ServerID != 0}, At: now,
			})
			if errors.Is(err, pgx.ErrNoRows) {
				continue // opened concurrently by another evaluation
			}
			if err != nil {
				return err
			}
			sum.Opened++
			ids, err := createDeliveries(ctx, q, a, notify.EventOpened)
			if err != nil {
				return err
			}
			deliveries = append(deliveries, ids...)
		}

		for subject, a := range bySubject {
			if seen[subject] {
				continue
			}
			resolved, err := q.ResolveAlert(ctx, db.ResolveAlertParams{ID: a.ID, At: &now})
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			sum.Resolved++
			ids, err := createDeliveries(ctx, q, resolved, notify.EventResolved)
			if err != nil {
				return err
			}
			deliveries = append(deliveries, ids...)
		}

		if len(deliveries) > 0 && enqueue != nil {
			if err := enqueue(ctx, tx, deliveries); err != nil {
				return fmt.Errorf("enqueue deliveries: %w", err)
			}
		}
		return nil
	})
}

// createDeliveries adds one delivery per enabled channel that takes this
// alert's severity. A resolve goes wherever the open went. An escalation to
// critical also reaches critical-only channels that never saw the warning.
func createDeliveries(ctx context.Context, q *db.Queries, a db.Alert, event string) ([]int64, error) {
	chans, err := q.ListEnabledChannels(ctx)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for _, ch := range chans {
		if !notify.Accepts(ch.MinSeverity, a.Severity) {
			continue
		}
		id, err := q.CreateDelivery(ctx, db.CreateDeliveryParams{AlertID: a.ID, ChannelID: ch.ID, Event: event})
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// MessageFor builds the channel-agnostic message for an alert event. (A
// dashboard link joins it when the UI has alert pages.)
func MessageFor(a db.Alert, event string) notify.Message {
	return notify.Message{
		AlertID: a.ID, Rule: a.Rule, Subject: a.Subject,
		Event: event, Severity: a.Severity, Stage: int(a.Stage), Title: a.Title, Detail: a.Detail,
		OpenedAt: a.OpenedAt, ResolvedAt: a.ResolvedAt,
	}
}
