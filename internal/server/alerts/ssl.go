// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/copanhq/copan/internal/server/checks"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/notify"
)

// SSLReminders are when a certificate's alert notifies: once as expiry comes
// within each of Days, critical within CriticalDays. Set in the dashboard
// (Settings → Alert thresholds, ssl_reminders); DefaultSSLReminders otherwise.
type SSLReminders struct {
	Days         []int // days before expiry, distinct, 1–MaxSSLReminderDays, longest first after Normalize
	CriticalDays int   // within this many days the alert is critical; 0: only once expired or invalid
}

// DefaultSSLReminders: 20, 15 and 7 days warn; 5 days, 2 days and the last
// day are critical.
var DefaultSSLReminders = SSLReminders{Days: []int{20, 15, 7, 5, 2, 1}, CriticalDays: 5}

const (
	MaxSSLReminderDays = 365
	maxSSLReminders    = 20
	// A stage is sslStageExpired − the days of the reminder reached, so it
	// rises as expiry nears and stays the same when the list is edited.
	// Expired or invalid is above every reminder.
	sslStageExpired = MaxSSLReminderDays + 1
)

// Normalize validates and sorts Days longest first.
func (s SSLReminders) Normalize() (SSLReminders, error) {
	days := slices.Clone(s.Days)
	slices.SortFunc(days, func(a, b int) int { return b - a })
	switch {
	case len(days) == 0:
		return s, errors.New("set at least one reminder day")
	case len(days) > maxSSLReminders:
		return s, fmt.Errorf("at most %d reminder days", maxSSLReminders)
	case days[len(days)-1] < 1 || days[0] > MaxSSLReminderDays:
		return s, fmt.Errorf("reminder days must be 1–%d", MaxSSLReminderDays)
	case len(slices.Compact(slices.Clone(days))) != len(days):
		return s, errors.New("reminder days must be distinct")
	case s.CriticalDays < 0 || s.CriticalDays > MaxSSLReminderDays:
		return s, fmt.Errorf("critical days must be 0–%d", MaxSSLReminderDays)
	}
	return SSLReminders{Days: days, CriticalDays: s.CriticalDays}, nil
}

// Window: the SSL check reports "warn" within this, the first reminder.
func (s SSLReminders) Window() time.Duration {
	return time.Duration(slices.Max(s.Days)) * 24 * time.Hour
}

// reached is the last (shortest) reminder that left is within; false
// before the first.
func (s SSLReminders) reached(left time.Duration) (days int, ok bool) {
	for _, d := range s.Days {
		if left <= time.Duration(d)*24*time.Hour && (!ok || d < days) {
			days, ok = d, true
		}
	}
	return days, ok
}

func (s SSLReminders) severity(days int) string {
	if days <= s.CriticalDays {
		return notify.SeverityCritical
	}
	return notify.SeverityWarning
}

// LoadSSLReminders reads the reminders set in the dashboard, or the default.
func LoadSSLReminders(ctx context.Context, q *db.Queries) (SSLReminders, error) {
	row, err := q.GetSSLReminders(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return DefaultSSLReminders, nil
	}
	if err != nil {
		return SSLReminders{}, err
	}
	s := SSLReminders{CriticalDays: int(row.CriticalDays)}
	for _, d := range row.Days {
		s.Days = append(s.Days, int(d))
	}
	if s, err = s.Normalize(); err != nil { // the table's checks allow duplicates
		return DefaultSSLReminders, nil
	}
	return s, nil
}

// SSLExpiring: one alert per certificate that notifies once at each reminder
// as expiry nears (Reminders, or those set in the dashboard when nil).
// Expired or invalid is a stage above every reminder, critical, so a
// certificate that ran out after its last reminder notifies once more.
// Renewal turns the expiry outside every reminder, which resolves the alert;
// the next expiry starts again in a new alert.
//
// It judges by the certificate's expiry, not the check's status, so a check
// that couldn't connect this time (unknown, last certificate kept) doesn't
// resolve the alert, and a reopened one doesn't notify a reminder twice.
type SSLExpiring struct{ Reminders *SSLReminders }

func (SSLExpiring) Name() string { return "ssl" }

func (r SSLExpiring) Evaluate(ctx context.Context, q *db.Queries, now time.Time) ([]Finding, error) {
	var rem SSLReminders
	if r.Reminders != nil {
		var err error
		if rem, err = r.Reminders.Normalize(); err != nil {
			return nil, err
		}
	} else {
		var err error
		if rem, err = LoadSSLReminders(ctx, q); err != nil {
			return nil, err
		}
	}
	rows, err := q.ChecksWithStatus(ctx, db.ChecksWithStatusParams{
		Type: checks.TypeSSL, Statuses: []string{checks.StatusOK, checks.StatusWarn, checks.StatusFail, checks.StatusUnknown},
	})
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
			f.Stage, f.Severity = sslStageExpired, notify.SeverityCritical
			f.Title, f.Detail = "SSL certificate invalid: "+c.Target, c.Message
		case cert.NotAfter.IsZero():
			if c.Status != checks.StatusWarn {
				continue // never connected, or nothing to judge
			}
			// "warn" without an expiry recorded: the first reminder, in the check's words.
			f.Stage, f.Severity = sslStageExpired-rem.Days[0], rem.severity(rem.Days[0])
			f.Title, f.Detail = "SSL certificate expires soon: "+c.Target, c.Message
		case expired: // the check says so, or it ran out since the last run
			f.Stage, f.Severity = sslStageExpired, notify.SeverityCritical
			f.Title, f.Detail = "SSL certificate expired: "+c.Target, certDetail("expired", cert.NotAfter, cert.Issuer)
		default:
			days, ok := rem.reached(left)
			if !ok {
				continue
			}
			f.Stage, f.Severity = sslStageExpired-days, rem.severity(days)
			f.Title = fmt.Sprintf("SSL certificate expires in %s: %s", timeLeft(left), c.Target)
			f.Detail = certDetail("expires", cert.NotAfter, cert.Issuer)
		}
		out = append(out, f)
	}
	return out, nil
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
