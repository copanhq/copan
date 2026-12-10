// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package alerts turns stored state (metrics, check results, host snapshots,
// agent liveness) into alerts: rules find what's wrong now, the engine opens
// an alert per new problem, resolves it when the problem is gone, and queues
// one delivery per notification channel for each of those events.
package alerts

import (
	"context"
	"fmt"
	"time"

	"github.com/copanhq/copan/internal/server/checks"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/notify"
)

// Finding is one problem a rule sees right now.
type Finding struct {
	// Subject identifies the problem within the rule; the same subject on the
	// next evaluation means the same alert.
	Subject  string
	Severity string // notify.SeverityWarning or notify.SeverityCritical
	// Stage grades the problem for rules that escalate (SSL expiry: 20 days,
	// 15 days, …). An open alert notifies again, once, each time a finding's
	// stage is above the highest it has reached; 0 for rules without stages.
	Stage    int
	Title    string
	Detail   string
	ServerID int64 // 0 when not about one server
}

// Rule finds current problems of one kind.
type Rule interface {
	Name() string
	Evaluate(ctx context.Context, q *db.Queries, now time.Time) ([]Finding, error)
}

// Defaults are the rules from CLAUDE.md, with its thresholds. CPU, memory,
// disk and network thresholds are set in the dashboard, fleet-wide and per
// server (alert_thresholds); the rest are fixed here.
func Defaults() []Rule {
	return []Rule{
		AgentSilent{After: 3 * time.Minute},
		SiteDown{MinFails: 2},
		SSLExpiring{}, // reminders from Settings → Alert thresholds
		DomainExpiring{},
		DiskFull{},
		MetricHigh{Metric: "cpu"},
		MetricHigh{Metric: "mem"},
		MetricHigh{Metric: "net"},
		HighLoad{Window: 10 * time.Minute, Factor: 2},
		ServiceFailed{},
		VulnDirect{},
		EOLSoftware{},
		DNSBroken{},
		DNSChanged{},
		AppUnhealthy{MinStreak: 2, Fresh: 5 * time.Minute},
		FailedJobsGrowing{Window: time.Hour, Fresh: 5 * time.Minute},
		SchedulerLate{After: 5 * time.Minute, Fresh: 5 * time.Minute},
		// Minutes arrive about a minute after they end: 6m covers the last 5.
		ServerErrorSpike{Window: 6 * time.Minute, MinRequests: 50, MinErrors: 10, Warn: 0.05, Critical: 0.25, Fresh: 5 * time.Minute},
	}
}

// AgentSilent: an enrolled agent stopped reporting.
type AgentSilent struct{ After time.Duration }

func (AgentSilent) Name() string { return "agent_silent" }

func (r AgentSilent) Evaluate(ctx context.Context, q *db.Queries, now time.Time) ([]Finding, error) {
	rows, err := q.SilentServers(ctx, ptr(now.Add(-r.After)))
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, s := range rows {
		out = append(out, Finding{
			Subject:  fmt.Sprintf("server:%d", s.ID),
			Severity: notify.SeverityCritical,
			Title:    "Agent silent: " + s.Name,
			Detail:   fmt.Sprintf("no report for %s (last %s UTC); the server may be down or the agent stopped", notify.Since(*s.LastSeenAt, now), s.LastSeenAt.UTC().Format("2006-01-02 15:04")),
			ServerID: s.ID,
		})
	}
	return out, nil
}

// SiteDown: uptime check failed MinFails times in a row.
type SiteDown struct{ MinFails int32 }

func (SiteDown) Name() string { return "site_down" }

func (r SiteDown) Evaluate(ctx context.Context, q *db.Queries, _ time.Time) ([]Finding, error) {
	rows, err := q.FailingChecks(ctx, db.FailingChecksParams{Type: checks.TypeUptime, Statuses: []string{checks.StatusFail}, MinFails: r.MinFails})
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, c := range rows {
		out = append(out, Finding{
			Subject:  fmt.Sprintf("check:%d", c.ID),
			Severity: notify.SeverityCritical,
			Title:    "Site down: " + c.Target,
			Detail:   fmt.Sprintf("%s (%d checks in a row)", c.Message, c.FailCount),
		})
	}
	return out, nil
}

// DomainExpiring: registration expired (critical) or expiring within 30 days (warning).
type DomainExpiring struct{}

func (DomainExpiring) Name() string { return "domain" }

func (DomainExpiring) Evaluate(ctx context.Context, q *db.Queries, _ time.Time) ([]Finding, error) {
	return checkFindings(ctx, q, checks.TypeDomain, "Domain expired: ", "Domain expires soon: ")
}

func checkFindings(ctx context.Context, q *db.Queries, typ, failTitle, warnTitle string) ([]Finding, error) {
	rows, err := q.ChecksWithStatus(ctx, db.ChecksWithStatusParams{Type: typ, Statuses: []string{checks.StatusWarn, checks.StatusFail}})
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, c := range rows {
		f := Finding{Subject: fmt.Sprintf("check:%d", c.ID), Detail: c.Message}
		if c.Status == checks.StatusFail {
			f.Severity, f.Title = notify.SeverityCritical, failTitle+c.Target
		} else {
			f.Severity, f.Title = notify.SeverityWarning, warnTitle+c.Target
		}
		out = append(out, f)
	}
	return out, nil
}

// DiskFull: a mount's space or inodes above the disk threshold (Settings →
// Alert thresholds; built in: warning above 85%, critical above 95%), judged
// on the latest sample.
type DiskFull struct{}

func (DiskFull) Name() string { return "disk_full" }

func (DiskFull) Evaluate(ctx context.Context, q *db.Queries, now time.Time) ([]Finding, error) {
	m, _ := LookupThresholdMetric("disk")
	ts, err := loadThresholds(ctx, q, m)
	if err != nil {
		return nil, err
	}
	rows, err := q.FullDisks(ctx, now.Add(-10*time.Minute))
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, d := range rows {
		t := ts.of(d.ServerID)
		sev, stage, ok := t.level(d.Value)
		if !ok {
			continue
		}
		what, kind := "Disk", "space"
		if d.Name == "disk.inodes_used_pct" {
			what, kind = "Inodes", "inodes"
		}
		out = append(out, Finding{
			Subject:  fmt.Sprintf("server:%d:%s:%s", d.ServerID, kind, d.Mount),
			Severity: sev,
			Stage:    stage,
			Title:    fmt.Sprintf("%s %.0f%% full: %s on %s", what, d.Value, d.Mount, d.ServerName),
			Detail:   fmt.Sprintf("%s used on %s is %.1f%% (%s)", kind, d.Mount, d.Value, t.describe("%")),
			ServerID: d.ServerID,
		})
	}
	return out, nil
}

// HighLoad: average 1-minute load over Window above Factor × logical CPUs.
type HighLoad struct {
	Window time.Duration
	Factor float64
}

func (HighLoad) Name() string { return "high_load" }

func (r HighLoad) Evaluate(ctx context.Context, q *db.Queries, now time.Time) ([]Finding, error) {
	since := now.Add(-r.Window)
	rows, err := q.LoadVsCores(ctx, since)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, l := range rows {
		// Only judge a full window: no alert from the first few samples after a start.
		if l.Cores <= 0 || l.FirstSample.After(since.Add(r.Window/5)) || l.AvgLoad <= r.Factor*l.Cores {
			continue
		}
		out = append(out, Finding{
			Subject:  fmt.Sprintf("server:%d", l.ServerID),
			Severity: notify.SeverityWarning,
			Title:    "High load: " + l.ServerName,
			Detail:   fmt.Sprintf("load averaged %.1f over %s on %.0f CPUs (alert above %.0f)", l.AvgLoad, r.Window, l.Cores, r.Factor*l.Cores),
			ServerID: l.ServerID,
		})
	}
	return out, nil
}

// ServiceFailed: a watched systemd unit is in the failed state.
type ServiceFailed struct{}

func (ServiceFailed) Name() string { return "service_failed" }

func (ServiceFailed) Evaluate(ctx context.Context, q *db.Queries, _ time.Time) ([]Finding, error) {
	rows, err := q.FailedServices(ctx)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, s := range rows {
		detail := "systemd reports the unit as failed"
		if s.Restarts > 0 {
			detail += fmt.Sprintf(" after %d automatic restarts", s.Restarts)
		}
		out = append(out, Finding{
			Subject:  fmt.Sprintf("server:%d:%s", s.ServerID, s.Unit),
			Severity: notify.SeverityCritical,
			Title:    fmt.Sprintf("Service failed: %s on %s", s.Unit, s.ServerName),
			Detail:   detail,
			ServerID: s.ServerID,
		})
	}
	return out, nil
}

func ptr[T any](v T) *T { return &v }
