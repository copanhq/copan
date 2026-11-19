// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package alerts

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/notify"
)

func TestSSLStageAndTimeLeft(t *testing.T) {
	const day = 24 * time.Hour
	for _, c := range []struct {
		left  time.Duration
		stage int
		text  string
	}{
		{20 * day, 1, "20 days"}, // check says warn, this clock disagrees: still the first stage
		{15 * day, 1, "15 days"},
		{15*day - time.Minute, 1, "15 days"},
		{12 * day, 1, "12 days"},
		{10 * day, 2, "10 days"},
		{10*day - time.Second, 2, "10 days"},
		{6 * day, 2, "6 days"},
		{5 * day, 3, "5 days"},
		{36 * time.Hour, 3, "2 days"},
		{25 * time.Hour, 3, "1 day"},
		{24 * time.Hour, 4, "24 hours"},
		{24*time.Hour - time.Minute, 4, "24 hours"},
		{90 * time.Minute, 4, "2 hours"},
		{61 * time.Minute, 4, "1 hour"},
		{20 * time.Minute, 4, "less than an hour"},
	} {
		if got := sslStage(SSLStages, c.left) + 1; got != c.stage {
			t.Errorf("stage(%s) = %d, want %d", c.left, got, c.stage)
		}
		if got := timeLeft(c.left); got != c.text {
			t.Errorf("timeLeft(%s) = %q, want %q", c.left, got, c.text)
		}
	}
}

// One certificate walked from 15 days left to expiry and renewal: exactly one
// notification per stage, none while the stage holds, a recovery on renewal,
// and a fresh alert from stage 1 on the next cycle.
func TestSSLEscalation(t *testing.T) {
	w := seed(t)
	ctx := context.Background()
	q := db.New(w.pool)
	notAfter := now.Add(30 * 24 * time.Hour)
	id := check(t, w.pool, "ssl", "pay.example.com", "ok", 0, "valid")
	setCert := func(status string, na time.Time) {
		t.Helper()
		exec(t, w.pool, `UPDATE checks SET status = $1, detail = jsonb_build_object('not_after', $2::text, 'issuer', 'R11') WHERE id = $3`,
			status, na.UTC().Format(time.RFC3339), id)
	}
	setCert("ok", notAfter)
	exec(t, w.pool, `UPDATE checks SET active = false WHERE type = 'ssl' AND id <> $1`, id) // only this certificate
	subject := fmt.Sprintf("check:%d", id)

	var at time.Time
	e := &Engine{Pool: w.pool, Rules: []Rule{SSLExpiring{Stages: SSLStages}}, Now: func() time.Time { return at }}
	alert := func() db.Alert {
		t.Helper()
		open, _ := q.ListOpenAlertsForRule(ctx, "ssl")
		for _, a := range open {
			if a.Subject == subject {
				return a
			}
		}
		t.Fatalf("no open ssl alert for %s", subject)
		return db.Alert{}
	}
	// step evaluates at expiry-left and checks what was queued, per channel.
	step := func(name string, left time.Duration, wantEvent string, wantChannels []int64, wantSev, wantTitle string, wantStage int16) {
		t.Helper()
		at = notAfter.Add(-left)
		_, queued := evaluate(t, e)
		var gotChannels []int64
		for _, did := range queued {
			d, err := q.GetDelivery(ctx, did)
			if err != nil {
				t.Fatal(err)
			}
			if d.Event != wantEvent {
				t.Errorf("%s: delivery event %q, want %q", name, d.Event, wantEvent)
			}
			gotChannels = append(gotChannels, d.ChannelID)
		}
		slices.Sort(gotChannels)
		if !slices.Equal(gotChannels, wantChannels) {
			t.Errorf("%s: deliveries to channels %v, want %v", name, gotChannels, wantChannels)
		}
		if wantTitle == "" {
			return
		}
		a := alert()
		if a.Severity != wantSev || a.Title != wantTitle || a.Stage != wantStage {
			t.Errorf("%s: alert %s/%d %q, want %s/%d %q", name, a.Severity, a.Stage, a.Title, wantSev, wantStage, wantTitle)
		}
	}
	ops, both := []int64{w.ops}, []int64{w.ops, w.pager}
	if w.ops > w.pager {
		both = []int64{w.pager, w.ops}
	}
	const day = 24 * time.Hour
	const host = ": pay.example.com"

	step("16 days, check ok", 16*day, "", nil, "", "", 0)
	setCert("warn", notAfter) // the check runs inside 15 days
	step("15 days", 15*day, notify.EventOpened, ops, "warning", "SSL certificate expires in 15 days"+host, 1)
	step("15 days again", 15*day-time.Minute, "", nil, "warning", "SSL certificate expires in 15 days"+host, 1)
	step("12 days", 12*day, "", nil, "warning", "SSL certificate expires in 12 days"+host, 1)
	step("10 days", 10*day, notify.EventEscalated, ops, "warning", "SSL certificate expires in 10 days"+host, 2)
	step("10 days again", 10*day-time.Hour, "", nil, "warning", "SSL certificate expires in 10 days"+host, 2)
	step("7 days", 7*day, "", nil, "warning", "SSL certificate expires in 7 days"+host, 2)
	step("5 days", 5*day, notify.EventEscalated, both, "critical", "SSL certificate expires in 5 days"+host, 3)
	step("3 days", 3*day, "", nil, "critical", "SSL certificate expires in 3 days"+host, 3)
	step("24 hours", 24*time.Hour, notify.EventEscalated, both, "critical", "SSL certificate expires in 24 hours"+host, 4)
	step("6 hours", 6*time.Hour, "", nil, "critical", "SSL certificate expires in 6 hours"+host, 4)

	// The text sent with the last warning says hours.
	m := MessageFor(alert(), notify.EventEscalated)
	if m.Title != "SSL certificate expires in 6 hours"+host || m.Detail != "certificate expires "+notAfter.UTC().Format("2006-01-02 15:04")+" UTC, issuer R11" || m.Stage != 4 {
		t.Errorf("message = %+v", m)
	}

	// Renewed: the check is ok again, the alert resolves with a recovery to both channels.
	renewed := notAfter.Add(90 * day)
	setCert("ok", renewed)
	at = notAfter.Add(-2 * time.Hour)
	sum, queued := evaluate(t, e)
	if sum.Resolved != 1 || len(queued) != 2 {
		t.Fatalf("renewal: %+v, queued %d", sum, len(queued))
	}
	for _, did := range queued {
		if d, _ := q.GetDelivery(ctx, did); d.Event != notify.EventResolved {
			t.Errorf("renewal delivery event %q", d.Event)
		}
	}
	if sum, queued := evaluate(t, e); sum.Resolved != 0 || len(queued) != 0 {
		t.Errorf("after renewal: %+v, queued %d", sum, len(queued))
	}

	// Next cycle starts at stage 1 in a new alert.
	notAfter = renewed
	setCert("warn", notAfter)
	step("next cycle, 14 days", 14*day, notify.EventOpened, ops, "warning", "SSL certificate expires in 14 days"+host, 1)
	all, _ := q.ListRecentAlerts(ctx, 50)
	n := 0
	for _, a := range all {
		if a.Subject == subject {
			n++
		}
	}
	if n != 2 {
		t.Errorf("alerts for the certificate = %d, want 2 (one per cycle)", n)
	}
}

// A certificate that runs out after its last warning notifies once more as
// expired; the check turning "fail" afterwards is the same stage.
func TestSSLExpiredAfterWarnings(t *testing.T) {
	w := seed(t)
	q := db.New(w.pool)
	notAfter := now.Add(12 * time.Hour)
	id := check(t, w.pool, "ssl", "pay.example.com", "warn", 0, "certificate expires soon")
	exec(t, w.pool, `UPDATE checks SET detail = jsonb_build_object('not_after', $1::text) WHERE id = $2`, notAfter.Format(time.RFC3339), id)
	exec(t, w.pool, `UPDATE checks SET active = false WHERE type = 'ssl' AND id <> $1`, id)
	at := now
	e := &Engine{Pool: w.pool, Rules: []Rule{SSLExpiring{Stages: SSLStages}}, Now: func() time.Time { return at }}

	if sum, _ := evaluate(t, e); sum.Opened != 1 {
		t.Fatalf("opened inside the last day: %+v", sum)
	}
	at = notAfter.Add(time.Minute) // expired before the check ran again
	if sum, queued := evaluate(t, e); sum.Escalated != 1 || len(queued) != 2 {
		t.Errorf("expired by the clock: %+v, queued %d", sum, len(queued))
	}
	exec(t, w.pool, `UPDATE checks SET status = 'fail', message = 'certificate expired' WHERE id = $1`, id)
	if sum, queued := evaluate(t, e); sum.Escalated != 0 || len(queued) != 0 {
		t.Errorf("check confirms expiry: %+v, queued %d", sum, len(queued))
	}
	open, _ := q.ListOpenAlertsForRule(context.Background(), "ssl")
	for _, a := range open {
		if a.Subject == fmt.Sprintf("check:%d", id) && (a.Stage != 5 || a.Title != "SSL certificate expired: pay.example.com") {
			t.Errorf("expired alert: %+v", a)
		}
	}
}
