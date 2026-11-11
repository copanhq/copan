// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package alerts

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/db/dbtest"
)

func TestDNSRules(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	exec(t, pool, `INSERT INTO servers (name, host) VALUES ('web-03', '{"addrs": ["203.0.113.10", "10.0.0.5"]}')`)
	exec(t, pool, `INSERT INTO sites (server_id, key, domains, stack, seen_at) VALUES (1, '/var/www/shop', '{shop.example.com,cdn.example.com,lb.example.com}', 'laravel', now())`)

	dnsCheck := func(typ, target, status string, fails int, current, approved string, ignore bool) int64 {
		var id int64
		err := pool.QueryRow(ctx, `INSERT INTO checks (target, type, status, fail_count, message, detail, checked_at)
			VALUES ($1, $2, $3, $4, 'msg for '||$1, $5, $6) RETURNING id`, target, typ, status, fails, current, now).Scan(&id)
		if err != nil {
			t.Fatal(err)
		}
		if approved != "" {
			exec(t, pool, `INSERT INTO dns_baselines (check_id, records, approved_at, ignore_addresses) VALUES ($1, $2, $3, $4)`, id, approved, now.Add(-24*time.Hour), ignore)
		}
		return id
	}
	dnsCheck("dns_zone", "example.com", "ok", 0,
		`{"records": {"NS": ["ns1.evil.net", "ns2.example.net"], "MX": ["10 mail.example.com"]}}`,
		`{"NS": ["ns1.example.net", "ns2.example.net"], "MX": ["10 mail.example.com"]}`, false)
	shop := dnsCheck("dns", "shop.example.com", "ok", 0, `{"records": {"A": ["198.51.100.1"]}}`, `{"A": ["203.0.113.10"]}`, false)
	dnsCheck("dns", "cdn.example.com", "ok", 0, `{"records": {"CNAME": ["new.cdn.net"]}}`, `{"CNAME": ["old.cdn.net"]}`, false)
	dnsCheck("dns", "lb.example.com", "ok", 0, `{"records": {"A": ["192.0.2.9"]}}`, `{"A": ["192.0.2.1"]}`, true)            // rotating addresses ignored
	dnsCheck("dns", "unknown.example.com", "unknown", 0, `{"records": {"A": ["192.0.2.9"]}}`, `{"A": ["192.0.2.1"]}`, false) // couldn't check: not a change
	dnsCheck("dns_zone", "broken.com", "fail", 2, `{}`, `{"NS": ["ns1.broken.com"]}`, false)                                 // no records recorded: only "broken"
	dnsCheck("dns", "flaky.example.com", "fail", 1, `{"records": {}}`, ``, false)                                            // one failure isn't enough
	dnsCheck("dns_zone", "mismatch.com", "warn", 0, `{"records": {"NS": ["a.net"]}}`, `{"NS": ["a.net"]}`, false)

	e := &Engine{Pool: pool, Rules: []Rule{DNSBroken{}, DNSChanged{}}, Now: func() time.Time { return now }}
	if _, err := e.Evaluate(ctx, nil); err != nil {
		t.Fatal(err)
	}
	open := openAlerts(t, pool)
	want := []string{
		"critical DNS broken: broken.com",
		"critical DNS no longer points at the server: shop.example.com",
		"critical Nameservers changed: example.com",
		"warning DNS changed: cdn.example.com",
		"warning DNS misconfigured: mismatch.com",
	}
	if !slices.Equal(open, want) {
		t.Fatalf("alerts:\n got %q\nwant %q", open, want)
	}

	var detail string
	pool.QueryRow(ctx, `SELECT detail FROM alerts WHERE title LIKE 'Nameservers%'`).Scan(&detail)
	if !strings.Contains(detail, "NS: ns1.example.net → ns1.evil.net") || !strings.Contains(detail, "approved 2026-11-09 12:00 UTC by the first check") {
		t.Errorf("detail: %q", detail)
	}

	// Accepting the new address resolves its alert on the next evaluation.
	if _, err := db.New(pool).AcceptDNSBaseline(ctx, db.AcceptDNSBaselineParams{CheckID: shop, At: now, ApprovedBy: "admin@example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Evaluate(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if open := openAlerts(t, pool); slices.ContainsFunc(open, func(s string) bool { return strings.Contains(s, "shop.example.com") }) {
		t.Errorf("still open after accept: %q", open)
	}
}

func openAlerts(t *testing.T, pool *pgxpool.Pool) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(), `SELECT severity || ' ' || title FROM alerts WHERE state = 'open' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}
