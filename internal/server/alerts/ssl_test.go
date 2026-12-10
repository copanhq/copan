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

func TestSSLRemindersReachedAndTimeLeft(t *testing.T) {
	const day = 24 * time.Hour
	rem, err := DefaultSSLReminders.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		left time.Duration
		days int // 0: before the first reminder
		sev  string
		text string
	}{
		{21 * day, 0, "", "21 days"},
		{20*day + time.Minute, 0, "", "20 days"},
		{20 * day, 20, "warning", "20 days"},
		{16 * day, 20, "warning", "16 days"},
		{15 * day, 15, "warning", "15 days"},
		{8 * day, 15, "warning", "8 days"},
		{7 * day, 7, "warning", "7 days"},
		{6 * day, 7, "warning", "6 days"},
		{5 * day, 5, "critical", "5 days"},
		{3 * day, 5, "critical", "3 days"},
		{2 * day, 2, "critical", "2 days"},
		{36 * time.Hour, 2, "critical", "2 days"},
		{25 * time.Hour, 2, "critical", "1 day"},
		{24 * time.Hour, 1, "critical", "24 hours"},
		{90 * time.Minute, 1, "critical", "2 hours"},
		{20 * time.Minute, 1, "critical", "less than an hour"},
	} {
		days, ok := rem.reached(c.left)
		if !ok {
			days = 0
		}
		if days != c.days {
			t.Errorf("reached(%s) = %d, want %d", c.left, days, c.days)
		}
		if ok && rem.severity(days) != c.sev {
			t.Errorf("severity(%d) = %s, want %s", days, rem.severity(days), c.sev)
		}
		if got := timeLeft(c.left); got != c.text {
			t.Errorf("timeLeft(%s) = %q, want %q", c.left, got, c.text)
		}
	}
	if rem.Window() != 20*day {
		t.Errorf("window = %s", rem.Window())
	}
}

func TestSSLRemindersNormalize(t *testing.T) {
	got, err := SSLReminders{Days: []int{1, 7, 30, 3}, CriticalDays: 3}.Normalize()
	if err != nil || !slices.Equal(got.Days, []int{30, 7, 3, 1}) || got.CriticalDays != 3 {
		t.Errorf("normalize = %+v, %v", got, err)
	}
	for _, bad := range []SSLReminders{
		{},
		{Days: []int{0, 5}},
		{Days: []int{366}},
		{Days: []int{5, 5}},
		{Days: []int{5}, CriticalDays: -1},
		{Days: make([]int, 21)},
	} {
		if _, err := bad.Normalize(); err == nil {
			t.Errorf("normalize(%+v) accepted", bad)
		}
	}
}

// One certificate walked from 20 days left to expiry and renewal with the
// default reminders (20, 15, 7, 5, 2 days and the last day): exactly one
// notification per reminder, none in between or while the check can't
// connect, a recovery on renewal, and a fresh alert on the next cycle.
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
	e := &Engine{Pool: w.pool, Rules: []Rule{SSLExpiring{}}, Now: func() time.Time { return at }} // reminders from the table: none set, the default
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

	step("21 days", 21*day, "", nil, "", "", 0)
	step("20 days, check still ok", 20*day, notify.EventOpened, ops, "warning", "SSL certificate expires in 20 days"+host, 346)
	setCert("warn", notAfter) // the check runs inside 20 days
	step("20 days again", 20*day-time.Minute, "", nil, "warning", "SSL certificate expires in 20 days"+host, 346)
	step("17 days", 17*day, "", nil, "warning", "SSL certificate expires in 17 days"+host, 346)
	step("15 days", 15*day, notify.EventEscalated, ops, "warning", "SSL certificate expires in 15 days"+host, 351)
	setCert("unknown", notAfter) // a run that couldn't connect keeps the last certificate (checks.Store)
	step("can't connect, 12 days", 12*day, "", nil, "warning", "SSL certificate expires in 12 days"+host, 351)
	setCert("warn", notAfter)
	step("10 days", 10*day, "", nil, "warning", "SSL certificate expires in 10 days"+host, 351)
	step("7 days", 7*day, notify.EventEscalated, ops, "warning", "SSL certificate expires in 7 days"+host, 359)
	step("5 days", 5*day, notify.EventEscalated, both, "critical", "SSL certificate expires in 5 days"+host, 361)
	step("3 days", 3*day, "", nil, "critical", "SSL certificate expires in 3 days"+host, 361)
	step("2 days", 2*day, notify.EventEscalated, both, "critical", "SSL certificate expires in 2 days"+host, 364)
	step("24 hours", 24*time.Hour, notify.EventEscalated, both, "critical", "SSL certificate expires in 24 hours"+host, 365)
	step("6 hours", 6*time.Hour, "", nil, "critical", "SSL certificate expires in 6 hours"+host, 365)

	// The text sent with the last warning says hours.
	m := MessageFor(alert(), notify.EventEscalated)
	if m.Title != "SSL certificate expires in 6 hours"+host || m.Detail != "certificate expires "+notAfter.UTC().Format("2006-01-02 15:04")+" UTC, issuer R11" || m.Stage != 365 {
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

	// Next cycle starts in a new alert, at the reminder it is within.
	notAfter = renewed
	setCert("warn", notAfter)
	step("next cycle, 14 days", 14*day, notify.EventOpened, ops, "warning", "SSL certificate expires in 14 days"+host, 351)

	// Reminders edited in the dashboard: the one already sent (15 days) isn't
	// sent again, the next one (10 days) is new.
	if _, err := q.SetSSLReminders(ctx, db.SetSSLRemindersParams{Days: []int16{15, 10, 1}, CriticalDays: 1}); err != nil {
		t.Fatal(err)
	}
	step("edited, 13 days", 13*day, "", nil, "warning", "SSL certificate expires in 13 days"+host, 351)
	step("edited, 10 days", 10*day, notify.EventEscalated, ops, "warning", "SSL certificate expires in 10 days"+host, 356)
	step("edited, 5 days: warning now", 5*day, "", nil, "warning", "SSL certificate expires in 5 days"+host, 356)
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
	e := &Engine{Pool: w.pool, Rules: []Rule{SSLExpiring{Reminders: &DefaultSSLReminders}}, Now: func() time.Time { return at }}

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
		if a.Subject == fmt.Sprintf("check:%d", id) && (a.Stage != sslStageExpired || a.Title != "SSL certificate expired: pay.example.com") {
			t.Errorf("expired alert: %+v", a)
		}
	}
}
