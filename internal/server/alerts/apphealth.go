// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/notify"
	"github.com/copanhq/copan/internal/server/vulns"
)

// Rules over what the framework libraries report (docs/app-health.md). They
// judge only answers newer than Fresh: an older one means the agent stopped
// polling, and agent_silent covers a silent agent. Subjects are "site:N",
// one alert per site and rule.

// AppUnhealthy: the app's health endpoint said fail, or couldn't be read,
// MinStreak times in a row (critical); or warn MinStreak times (warning).
type AppUnhealthy struct {
	MinStreak int32
	Fresh     time.Duration
}

func (AppUnhealthy) Name() string { return "app_health" }

func (r AppUnhealthy) Evaluate(ctx context.Context, q *db.Queries, now time.Time) ([]Finding, error) {
	rows, err := q.FreshAppHealth(ctx, now.Add(-r.Fresh))
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, h := range rows {
		if h.Streak < r.MinStreak || h.Status == "ok" {
			continue
		}
		site := vulns.SiteName(h.Domains, h.Path)
		f := Finding{Subject: fmt.Sprintf("site:%d", h.SiteID), ServerID: h.ServerID}
		switch h.Status {
		case "warn":
			f.Severity, f.Title = notify.SeverityWarning, "App degraded: "+site
			f.Detail = checkLines(h.Checks, "warn")
		case "unreachable":
			f.Severity, f.Title = notify.SeverityCritical, "App health unreachable: "+site
			f.Detail = h.Error
		default:
			f.Severity, f.Title = notify.SeverityCritical, "App unhealthy: "+site
			f.Detail = checkLines(h.Checks, "fail")
			if f.Detail == "" {
				f.Detail = h.Error
			}
		}
		f.Detail = strings.TrimSpace(f.Detail + fmt.Sprintf("\n(%d answers in a row, since %s UTC)", h.Streak, h.ChangedAt.UTC().Format("2006-01-02 15:04")))
		out = append(out, f)
	}
	return out, nil
}

// checkLines lists the checks with the given status: "database: connection refused".
func checkLines(raw json.RawMessage, status string) string {
	var cs []struct{ Name, Status, Message string }
	json.Unmarshal(raw, &cs)
	var lines []string
	for _, c := range cs {
		if c.Status == status {
			l := c.Name
			if c.Message != "" {
				l += ": " + c.Message
			}
			lines = append(lines, l)
		}
	}
	return strings.Join(lines, "\n")
}

// FailedJobsGrowing: the app's failed jobs count is higher than at the start
// of Window. It resolves once the count has stayed level for a Window.
type FailedJobsGrowing struct {
	Window, Fresh time.Duration
}

func (FailedJobsGrowing) Name() string { return "failed_jobs" }

func (r FailedJobsGrowing) Evaluate(ctx context.Context, q *db.Queries, now time.Time) ([]Finding, error) {
	rows, err := q.FailedJobsGrowth(ctx, now.Add(-r.Window))
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, g := range rows {
		if g.Last <= g.First || g.LastAt.Before(now.Add(-r.Fresh)) {
			continue
		}
		out = append(out, Finding{
			Subject:  fmt.Sprintf("site:%d", g.SiteID),
			Severity: notify.SeverityWarning,
			Title:    "Failed jobs growing: " + vulns.SiteName(g.Domains, g.Path),
			Detail:   fmt.Sprintf("%d → %d failed jobs since %s UTC", g.First, g.Last, g.FirstAt.UTC().Format("15:04")),
			ServerID: g.ServerID,
		})
	}
	return out, nil
}

// SchedulerLate: the app's scheduler last ran more than After before the
// health answer reported it. Both times come from the same machine, so
// clock skew to the server doesn't matter.
type SchedulerLate struct {
	After, Fresh time.Duration
}

func (SchedulerLate) Name() string { return "scheduler" }

func (r SchedulerLate) Evaluate(ctx context.Context, q *db.Queries, now time.Time) ([]Finding, error) {
	rows, err := q.FreshAppHealth(ctx, now.Add(-r.Fresh))
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, h := range rows {
		if h.SchedulerLastRunAt == nil || h.CheckedAt.Sub(*h.SchedulerLastRunAt) <= r.After {
			continue
		}
		out = append(out, Finding{
			Subject:  fmt.Sprintf("site:%d", h.SiteID),
			Severity: notify.SeverityCritical,
			Title:    "Scheduler not running: " + vulns.SiteName(h.Domains, h.Path),
			Detail: fmt.Sprintf("last run %s before the latest health check (%s UTC); check the cron entry or the scheduler service",
				notify.Since(*h.SchedulerLastRunAt, h.CheckedAt), h.SchedulerLastRunAt.UTC().Format("2006-01-02 15:04")),
			ServerID: h.ServerID,
		})
	}
	return out, nil
}
