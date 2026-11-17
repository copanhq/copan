// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package alerts

import (
	"context"
	"fmt"
	"time"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/notify"
)

// ServerErrorSpike: a virtual host (nginx server block) answers with 5xx to
// at least Warn (warning) or Critical (critical) of its requests over
// Window, from the access logs. MinRequests and MinErrors keep a quiet
// vhost's two failed bot requests from paging anyone. A vhost whose newest
// minute is older than Fresh has no current data (agent silent has its own
// alert), so it is not judged. Subject "server:N:nginx:VHOST".
type ServerErrorSpike struct {
	Window                 time.Duration
	MinRequests, MinErrors int64
	Warn, Critical         float64
	Fresh                  time.Duration
}

func (ServerErrorSpike) Name() string { return "nginx_5xx" }

func (r ServerErrorSpike) Evaluate(ctx context.Context, q *db.Queries, now time.Time) ([]Finding, error) {
	rows, err := q.NginxErrorRates(ctx, now.Add(-r.Window))
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, s := range rows {
		if s.Requests < r.MinRequests || s.Errors < r.MinErrors || s.LastMinute.Before(now.Add(-r.Fresh)) {
			continue
		}
		share := float64(s.Errors) / float64(s.Requests)
		sev := ""
		switch {
		case share >= r.Critical:
			sev = notify.SeverityCritical
		case share >= r.Warn:
			sev = notify.SeverityWarning
		default:
			continue
		}
		out = append(out, Finding{
			Subject:  fmt.Sprintf("server:%d:nginx:%s", s.ServerID, s.Vhost),
			Severity: sev,
			Title:    fmt.Sprintf("5xx errors: %s on %s", vhostName(s.Vhost), s.ServerName),
			Detail: fmt.Sprintf("%.0f%% of requests failed with 5xx (%d of %d) in the last %d minutes",
				share*100, s.Errors, s.Requests, int(r.Window/time.Minute)),
			ServerID: s.ServerID,
		})
	}
	return out, nil
}

// vhostName is how alerts and the dashboard name a vhost.
func vhostName(v string) string {
	switch v {
	case "":
		return "unattributed requests"
	case "_":
		return "the default server"
	}
	return v
}
