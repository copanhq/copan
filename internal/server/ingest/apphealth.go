// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package ingest

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/internal/server/db"
)

var healthStatus = map[agentv1.HealthStatus]string{
	agentv1.HealthStatus_HEALTH_STATUS_OK:          "ok",
	agentv1.HealthStatus_HEALTH_STATUS_WARN:        "warn",
	agentv1.HealthStatus_HEALTH_STATUS_FAIL:        "fail",
	agentv1.HealthStatus_HEALTH_STATUS_UNREACHABLE: "unreachable",
}

// healthCheck is one element of app_health.checks.
type healthCheck struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Message    string `json:"message,omitempty"`
	DurationMS uint32 `json:"duration_ms,omitempty"`
}

// Limits on what an app can make the server store: the values come from the
// app's own endpoint, through the agent.
const (
	maxHealthChecks = 50
	maxHealthText   = 500
)

// storeAppHealth records one polling round. Each answer names its site by
// path, or by domain for a path-less one; an answer that matches no live
// site of this server, or more than one, is dropped.
func storeAppHealth(ctx context.Context, q *db.Queries, serverID int64, at time.Time, s *agentv1.AppHealthSample) (stored int, err error) {
	sites, err := q.LiveSitesOfServer(ctx, serverID)
	if err != nil {
		return 0, err
	}
	for _, h := range s.GetSites() {
		siteID, ok := matchSite(sites, h.GetPath(), h.GetDomain())
		if !ok {
			continue
		}
		status, ok := healthStatus[h.GetStatus()]
		if !ok {
			continue // unspecified: an agent bug, nothing to judge
		}
		checks := make([]healthCheck, 0, min(len(h.GetChecks()), maxHealthChecks))
		for _, c := range h.GetChecks()[:min(len(h.GetChecks()), maxHealthChecks)] {
			cs, ok := healthStatus[c.GetStatus()]
			if !ok || cs == "unreachable" {
				cs = "warn"
			}
			checks = append(checks, healthCheck{
				Name: clip(c.GetName(), 100), Status: cs, Message: clip(c.GetMessage(), maxHealthText), DurationMS: c.GetDurationMs(),
			})
		}
		checksJSON, err := json.Marshal(checks)
		if err != nil {
			return stored, err
		}
		p := db.UpsertAppHealthParams{
			SiteID: siteID, Url: clip(h.GetUrl(), maxHealthText), Status: status,
			Error: clip(h.GetError(), maxHealthText), Checks: checksJSON,
			FailedJobs: optInt8(h.FailedJobs), QueueSize: optInt8(h.QueueSize), PendingMigrations: optInt8(h.PendingMigrations),
			Debug: h.GetDebug(), Environment: clip(h.GetEnvironment(), 50), CheckedAt: at,
		}
		if h.GetHttpStatus() > 0 {
			p.HttpStatus = pgtype.Int4{Int32: int32(h.GetHttpStatus()), Valid: true}
		}
		if h.GetHttpStatus() > 0 || status != "unreachable" {
			p.LatencyMs = pgtype.Int4{Int32: int32(min(h.GetLatencyMs(), 1<<30)), Valid: true}
		}
		if t := h.GetSchedulerLastRunAt(); t != nil {
			v := t.AsTime()
			p.SchedulerLastRunAt = &v
		}
		if _, err := q.UpsertAppHealth(ctx, p); err != nil {
			return stored, err
		}
		// History takes late answers too: they are still facts about that time.
		if err := q.InsertAppHealthRun(ctx, db.InsertAppHealthRunParams{
			Time: at, SiteID: siteID, Status: status, LatencyMs: p.LatencyMs, FailedJobs: p.FailedJobs, QueueSize: p.QueueSize,
		}); err != nil {
			return stored, err
		}
		stored++
	}
	return stored, nil
}

func matchSite(sites []db.LiveSitesOfServerRow, path, domain string) (int64, bool) {
	if path != "" {
		for _, s := range sites {
			if s.Path == path {
				return s.ID, true
			}
		}
	}
	// agent.yaml can name a site by domain and leave its path to discovery.
	var found []int64
	for _, s := range sites {
		if domain != "" && slices.Contains(s.Domains, domain) {
			found = append(found, s.ID)
		}
	}
	if len(found) == 1 {
		return found[0], true
	}
	return 0, false // none, or a domain shared by two apps: don't guess
}

func optInt8(v *int64) pgtype.Int8 {
	if v == nil {
		return pgtype.Int8{}
	}
	return pgtype.Int8{Int64: *v, Valid: true}
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
