// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/copanhq/copan/internal/server/checks"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/notify"
)

// SSLStage is one step of certificate expiry warnings.
type SSLStage struct {
	Within   time.Duration // reached once the certificate expires within this
	Severity string
}

// SSLStages are the default expiry warnings, longest first: 15 and 10 days
// warn, 5 days and 24 hours are critical. The first is the SSL check's own
// threshold: the check reports "warn" only inside it.
var SSLStages = []SSLStage{
	{Within: checks.DefaultSSLWarn, Severity: notify.SeverityWarning},
	{Within: 10 * 24 * time.Hour, Severity: notify.SeverityWarning},
	{Within: 5 * 24 * time.Hour, Severity: notify.SeverityCritical},
	{Within: 24 * time.Hour, Severity: notify.SeverityCritical},
}

// SSLExpiring: one alert per certificate that escalates as expiry nears,
// with a notification at each of Stages (stage 1 is Stages[0]). Invalid or
// expired is the stage after the last, critical, so a certificate that ran
// out after its last warning notifies once more. Renewal past the first
// stage turns the check "ok", which resolves the alert; the next expiry
// starts again from stage 1 in a new alert.
type SSLExpiring struct{ Stages []SSLStage }

func (SSLExpiring) Name() string { return "ssl" }

func (r SSLExpiring) Evaluate(ctx context.Context, q *db.Queries, now time.Time) ([]Finding, error) {
	stages := r.Stages
	if len(stages) == 0 {
		stages = SSLStages
	}
	rows, err := q.ChecksWithStatus(ctx, db.ChecksWithStatusParams{Type: checks.TypeSSL, Statuses: []string{checks.StatusWarn, checks.StatusFail}})
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, c := range rows {
		var cert struct {
			NotAfter time.Time `json:"not_after"`
			Issuer   string    `json:"issuer"`
		}
		_ = json.Unmarshal(c.Detail, &cert) // missing or unreadable: zero NotAfter, handled below
		f := Finding{Subject: fmt.Sprintf("check:%d", c.ID)}
		left := cert.NotAfter.Sub(now)
		expired := !cert.NotAfter.IsZero() && left <= 0
		switch {
		case c.Status == checks.StatusFail && !expired:
			f.Stage, f.Severity = len(stages)+1, notify.SeverityCritical
			f.Title, f.Detail = "SSL certificate invalid: "+c.Target, c.Message
		case cert.NotAfter.IsZero(): // no expiry recorded: the first stage, in the check's words
			f.Stage, f.Severity = 1, stages[0].Severity
			f.Title, f.Detail = "SSL certificate expires soon: "+c.Target, c.Message
		case expired: // the check says so, or it ran out since the last run
			f.Stage, f.Severity = len(stages)+1, notify.SeverityCritical
			f.Title, f.Detail = "SSL certificate expired: "+c.Target, certDetail("expired", cert.NotAfter, cert.Issuer)
		default:
			i := sslStage(stages, left)
			f.Stage, f.Severity = i+1, stages[i].Severity
			f.Title = fmt.Sprintf("SSL certificate expires in %s: %s", timeLeft(left), c.Target)
			f.Detail = certDetail("expires", cert.NotAfter, cert.Issuer)
		}
		out = append(out, f)
	}
	return out, nil
}

// sslStage is the index of the last (shortest) stage that left is within.
// The check said "warn", so a certificate just past the first stage by this
// clock still counts as the first.
func sslStage(stages []SSLStage, left time.Duration) int {
	i := 0
	for j, s := range stages {
		if left <= s.Within {
			i = j
		}
	}
	return i
}

// timeLeft: "10 days", or hours within the last day ("18 hours"). Rounded,
// so crossing a stage reads as that stage ("5 days", "24 hours").
func timeLeft(d time.Duration) string {
	if d <= 24*time.Hour {
		if d < time.Hour {
			return "less than an hour"
		}
		h := int(math.Round(d.Hours()))
		return plural(h, "hour", "hours")
	}
	n := int(math.Round(d.Hours() / 24))
	return plural(n, "day", "days")
}

func certDetail(verb string, notAfter time.Time, issuer string) string {
	s := fmt.Sprintf("certificate %s %s UTC", verb, notAfter.UTC().Format("2006-01-02 15:04"))
	if issuer != "" {
		s += ", issuer " + issuer
	}
	return s
}
