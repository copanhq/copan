// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/db/dbtest"
	"github.com/copanhq/copan/internal/server/notify"
	"github.com/copanhq/copan/internal/server/secrets"
)

var now = time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

func exec(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func server(t *testing.T, pool *pgxpool.Pool, name string, lastSeen time.Time) int64 {
	t.Helper()
	var id int64
	err := pool.QueryRow(context.Background(),
		`INSERT INTO servers (name, token_hash, last_seen_at) VALUES ($1, digest_stub($1), $2) RETURNING id`, name, lastSeen).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func metric(t *testing.T, pool *pgxpool.Pool, server int64, at time.Time, name, tag string, v float64) {
	exec(t, pool, `INSERT INTO metrics (time, server_id, name, tag, value) VALUES ($1, $2, $3, $4, $5)`, at, server, name, tag, v)
}

func check(t *testing.T, pool *pgxpool.Pool, typ, target, status string, fails int, msg string) int64 {
	var id int64
	pool.QueryRow(context.Background(), `INSERT INTO checks (target, type, status, fail_count, message, checked_at)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`, target, typ, status, fails, msg, now).Scan(&id)
	return id
}

func channel(t *testing.T, pool *pgxpool.Pool, name, minSev string, enabled bool) int64 {
	var id int64
	pool.QueryRow(context.Background(), `INSERT INTO alert_channels (name, type, config, min_severity, enabled)
		VALUES ($1, 'telegram', '{}', $2, $3) RETURNING id`, name, minSev, enabled).Scan(&id)
	return id
}

type world struct {
	pool            *pgxpool.Pool
	silent, busy    int64
	siteDown, flaky int64
	ops, pager, off int64
}

func seed(t *testing.T) world {
	pool := dbtest.New(t)
	exec(t, pool, `CREATE FUNCTION digest_stub(text) RETURNS bytea LANGUAGE sql AS $$ SELECT convert_to($1, 'UTF8') $$`)
	w := world{pool: pool}

	w.silent = server(t, pool, "web-silent", now.Add(-10*time.Minute))
	w.busy = server(t, pool, "web-busy", now.Add(-30*time.Second))
	exec(t, pool, `INSERT INTO servers (name) VALUES ('never-enrolled')`) // no token, never seen: not "silent"
	quiet := server(t, pool, "web-new", now.Add(-time.Minute))

	// Disk: one mount warning, one critical, inodes fine.
	metric(t, pool, w.busy, now.Add(-time.Minute), "disk.used_pct", "/var", 91)
	metric(t, pool, w.busy, now.Add(-time.Minute), "disk.used_pct", "/", 97.2)
	metric(t, pool, w.busy, now.Add(-time.Minute), "disk.inodes_used_pct", "/", 40)
	metric(t, pool, w.busy, now.Add(-20*time.Minute), "disk.used_pct", "/old", 99) // outside the window

	// Load 9 on 4 CPUs over a full 10-minute window; web-new only has 2 minutes of data.
	for i := range 10 {
		metric(t, pool, w.busy, now.Add(-time.Duration(i)*time.Minute), "load.1", "", 9)
		metric(t, pool, quiet, now.Add(-time.Duration(i%2)*time.Minute), "load.1", "", 9)
	}
	metric(t, pool, w.busy, now.Add(-time.Minute), "cpu.cores", "", 4)
	metric(t, pool, quiet, now.Add(-time.Minute), "cpu.cores", "", 4)

	exec(t, pool, `UPDATE servers SET host = $1 WHERE id = $2`,
		`{"services": [{"unit": "php8.2-fpm.service", "active": "failed", "restarts": 5}, {"unit": "nginx.service", "active": "active"}]}`, w.busy)

	w.siteDown = check(t, pool, "uptime", "shop.example.com", "fail", 3, "HTTP 502 in 80ms")
	w.flaky = check(t, pool, "uptime", "blog.example.com", "fail", 1, "timeout") // one failure is not "down"
	check(t, pool, "ssl", "shop.example.com", "warn", 0, "certificate expires 2026-11-15 (5 days)")
	check(t, pool, "ssl", "ok.example.com", "ok", 0, "valid")
	check(t, pool, "domain", "example.com", "fail", 1, "registration expired 2026-11-01")

	w.ops = channel(t, pool, "ops", "warning", true)
	w.pager = channel(t, pool, "pager", "critical", true)
	w.off = channel(t, pool, "old", "warning", false)
	return w
}

func evaluate(t *testing.T, e *Engine) (Summary, []int64) {
	t.Helper()
	var queued []int64
	sum, err := e.Evaluate(context.Background(), func(_ context.Context, _ pgx.Tx, ids []int64) error {
		queued = append(queued, ids...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return sum, queued
}

func TestDefaultRules(t *testing.T) {
	w := seed(t)
	e := &Engine{Pool: w.pool, Rules: Defaults(), Now: func() time.Time { return now }}
	sum, queued := evaluate(t, e)

	q := db.New(w.pool)
	open, _ := q.ListOpenAlerts(context.Background())
	var got []string
	for _, a := range open {
		got = append(got, a.Rule+" "+a.Severity+" "+a.Title)
	}
	sort.Strings(got)
	want := []string{
		"agent_silent critical Agent silent: web-silent",
		"disk_full critical Disk 97% full: / on web-busy",
		"disk_full warning Disk 91% full: /var on web-busy",
		"domain critical Domain expired: example.com",
		"high_load warning High load: web-busy",
		"service_failed critical Service failed: php8.2-fpm.service on web-busy",
		"site_down critical Site down: shop.example.com",
		"ssl warning SSL certificate expires soon: shop.example.com",
	}
	if !slices.Equal(got, want) {
		t.Errorf("open alerts:\n got %q\nwant %q", got, want)
	}
	if sum.Opened != len(want) || sum.Resolved != 0 || len(sum.Failed) != 0 {
		t.Errorf("summary = %+v", sum)
	}

	// Deliveries: warnings to ops only, criticals to ops and pager, nothing to the disabled channel.
	deliveries := map[int64]int{}
	for _, a := range open {
		ds, _ := q.ListDeliveries(context.Background(), a.ID)
		for _, d := range ds {
			deliveries[d.ChannelID]++
			if a.Severity == "warning" && d.ChannelID == w.pager {
				t.Errorf("warning %q delivered to the critical-only channel", a.Title)
			}
		}
	}
	if deliveries[w.ops] != 8 || deliveries[w.pager] != 5 || deliveries[w.off] != 0 {
		t.Errorf("deliveries per channel = %v", deliveries)
	}
	if len(queued) != 13 {
		t.Errorf("queued %d deliveries, want 13 (enqueued in the same transaction)", len(queued))
	}

	// Same state again: nothing new, no duplicate notifications.
	sum, queued = evaluate(t, e)
	if sum.Opened != 0 || sum.Resolved != 0 || len(queued) != 0 || sum.Firing != len(want) {
		t.Errorf("second evaluation: %+v, queued %d", sum, len(queued))
	}

	// Problems fixed: the agent reports again, the site is back.
	exec(t, w.pool, `UPDATE servers SET last_seen_at = $1 WHERE id = $2`, now, w.silent)
	exec(t, w.pool, `UPDATE checks SET status = 'ok', fail_count = 0 WHERE id = $1`, w.siteDown)
	sum, queued = evaluate(t, e)
	if sum.Resolved != 2 || sum.Opened != 0 || len(queued) != 4 { // 2 criticals × (ops + pager)
		t.Errorf("after fixes: %+v, queued %d", sum, len(queued))
	}
	all, _ := q.ListRecentAlerts(context.Background(), 50)
	for _, a := range all {
		if a.Rule == "site_down" && (a.State != "resolved" || a.ResolvedAt == nil || !a.ResolvedAt.Equal(now)) {
			t.Errorf("site_down alert: %+v", a)
		}
	}

	// Down again later: a new alert, not a reopened one.
	exec(t, w.pool, `UPDATE checks SET status = 'fail', fail_count = 2 WHERE id = $1`, w.siteDown)
	if sum, _ := evaluate(t, e); sum.Opened != 1 {
		t.Errorf("site down again: %+v", sum)
	}
}

type brokenRule struct{ findings []Finding }

func (brokenRule) Name() string { return "broken" }
func (r *brokenRule) Evaluate(context.Context, *db.Queries, time.Time) ([]Finding, error) {
	if r.findings == nil {
		return nil, errors.New("query timed out")
	}
	return r.findings, nil
}

func TestFailingRuleKeepsItsAlerts(t *testing.T) {
	w := seed(t)
	r := &brokenRule{findings: []Finding{{Subject: "x", Severity: "warning", Title: "Something"}}}
	e := &Engine{Pool: w.pool, Rules: []Rule{r, SiteDown{MinFails: 2}}, Now: func() time.Time { return now }}
	if sum, _ := evaluate(t, e); sum.Opened != 2 {
		t.Fatalf("setup: %+v", sum)
	}

	r.findings = nil // the rule now errors
	sum, _ := evaluate(t, e)
	if !slices.Equal(sum.Failed, []string{"broken"}) || sum.Resolved != 0 {
		t.Errorf("summary = %+v: a failing rule must not resolve its alerts", sum)
	}
	open, _ := db.New(w.pool).ListOpenAlertsForRule(context.Background(), "broken")
	if len(open) != 1 {
		t.Errorf("open broken alerts = %d", len(open))
	}
}

func TestSeverityEscalates(t *testing.T) {
	w := seed(t)
	e := &Engine{Pool: w.pool, Rules: []Rule{DiskFull{Warn: 85, Critical: 95}}, Now: func() time.Time { return now }}
	evaluate(t, e)
	metric(t, w.pool, w.busy, now.Add(-10*time.Second), "disk.used_pct", "/var", 96) // /var grows
	evaluate(t, e)
	open, _ := db.New(w.pool).ListOpenAlertsForRule(context.Background(), "disk_full")
	for _, a := range open {
		if a.Subject == "server:"+strconv.FormatInt(w.busy, 10)+":space:/var" && (a.Severity != "critical" || a.Title != "Disk 96% full: /var on web-busy") {
			t.Errorf("escalation: %+v", a)
		}
	}
	if len(open) != 2 {
		t.Errorf("open disk alerts = %d, want the same 2 (updated, not duplicated)", len(open))
	}
}

func TestVulnAndEOLRules(t *testing.T) {
	w := seed(t)
	ctx := context.Background()
	// One site with an EOL PHP and a critical CVE in a direct dependency;
	// the same CVE as a dev dependency elsewhere must not count.
	exec(t, w.pool, `INSERT INTO sites (server_id, key, domains, path, stack, runtime, framework_version, seen_at) VALUES
		($1, '/var/www/shop', '{shop.example.com}', '/var/www/shop', 'laravel', '{"php": "7.4"}', '8.83.27', now()),
		($1, '/var/www/tools', '{tools.example.com}', '/var/www/tools', 'laravel', '{"php": "8.4"}', '', now())`, w.busy)
	exec(t, w.pool, `INSERT INTO packages (purl, ecosystem, name, version) VALUES
		('pkg:composer/laravel/framework@8.83.27', 'composer', 'laravel/framework', '8.83.27'),
		('pkg:composer/phpunit/phpunit@9.0.0', 'composer', 'phpunit/phpunit', '9.0.0')`)
	exec(t, w.pool, `INSERT INTO site_packages (site_id, package_id, direct, dev)
		SELECT s.id, p.id, true, p.name = 'phpunit/phpunit' FROM sites s, packages p WHERE s.key = '/var/www/shop'`)
	exec(t, w.pool, `INSERT INTO vulns (id, aliases, summary, severity, cvss_score, url, fetched_at) VALUES
		('GHSA-crit', '{CVE-2024-0001}', 'SQL injection in query builder', 'critical', 9.8, 'https://github.com/advisories/GHSA-crit', now()),
		('GHSA-dev', '{}', 'test runner issue', 'high', 7.5, 'https://example.org', now())`)
	exec(t, w.pool, `INSERT INTO package_vulns (package_id, vuln_id, fixed_in)
		SELECT id, 'GHSA-crit', '{8.83.28}'::text[] FROM packages WHERE name = 'laravel/framework'
		UNION ALL SELECT id, 'GHSA-dev', '{9.6.0}'::text[] FROM packages WHERE name = 'phpunit/phpunit'`)
	exec(t, w.pool, `INSERT INTO eol_cycles (product, cycle, eol_from, is_eol, latest, release_date, fetched_at) VALUES
		('php', '7.4', '2022-11-28', true, '7.4.33', '2019-11-28', now()),
		('php', '8.4', '2028-12-31', false, '8.4.14', '2024-11-21', now())`)
	exec(t, w.pool, `UPDATE servers SET host = '{"os": {"id": "ubuntu", "versionId": "18.04", "prettyName": "Ubuntu 18.04.6 LTS"}}' WHERE id = $1`, w.silent)
	exec(t, w.pool, `INSERT INTO eol_cycles (product, cycle, eol_from, is_eol, latest, release_date, fetched_at) VALUES
		('ubuntu', '18.04', '2023-05-31', true, '18.04.6', '2018-04-26', now())`)

	e := &Engine{Pool: w.pool, Rules: []Rule{VulnDirect{}, EOLSoftware{}}, Now: func() time.Time { return now }}
	if sum, _ := evaluate(t, e); sum.Opened != 3 {
		t.Fatalf("opened %+v", sum)
	}
	open, _ := db.New(w.pool).ListOpenAlerts(ctx)
	got := map[string]db.Alert{}
	for _, a := range open {
		got[a.Rule+" "+a.Subject] = a
	}
	v, ok := got["vuln pkg:laravel/framework@8.83.27"]
	if !ok || v.Severity != "critical" || v.Title != "laravel/framework 8.83.27: 1 critical/high vulnerability on 1 site" ||
		!strings.Contains(v.Detail, "critical CVE-2024-0001: SQL injection in query builder (fixed in 8.83.28)") ||
		!strings.Contains(v.Detail, "Sites: shop.example.com (web-busy)") {
		t.Errorf("vuln alert: %+v", v)
	}
	if _, ok := got["vuln pkg:phpunit/phpunit@9.0.0"]; ok {
		t.Error("a dev dependency's vulnerability must not alert")
	}
	site := got["eol site:"+strconv.FormatInt(siteID(t, w.pool, "/var/www/shop"), 10)]
	if site.Title != "End-of-life software on shop.example.com: PHP 7.4" || !strings.Contains(site.Detail, "reached end of life 2022-11-28 (latest: 8.4.14)") {
		t.Errorf("site eol alert: %+v", site)
	}
	if os := got["eol server:"+strconv.FormatInt(w.silent, 10)+":os"]; os.Title != "End-of-life OS on web-silent: Ubuntu 18.04" {
		t.Errorf("os eol alert: %+v", os)
	}

	// Muted fleet-wide: the alert resolves. The mute expires: it opens again.
	exec(t, w.pool, `INSERT INTO vuln_mutes (vuln_id, justification, note, expires_at)
		VALUES ('CVE-2024-0001', 'vulnerable_code_not_in_execute_path', 'query builder not used', now() + interval '1 hour')`)
	if sum, _ := evaluate(t, e); sum.Resolved != 1 || sum.Opened != 0 {
		t.Errorf("after mute: %+v, want the vuln alert resolved", sum)
	}
	exec(t, w.pool, `UPDATE vuln_mutes SET expires_at = now() - interval '1 second'`)
	if sum, _ := evaluate(t, e); sum.Opened != 1 {
		t.Errorf("after the mute expired: %+v, want the vuln alert open again", sum)
	}

	// The site is upgraded: lock file now pulls the fixed version.
	exec(t, w.pool, `DELETE FROM site_packages`)
	exec(t, w.pool, `UPDATE sites SET runtime = '{"php": "8.4"}' WHERE key = '/var/www/shop'`)
	if sum, _ := evaluate(t, e); sum.Resolved != 2 {
		t.Errorf("after upgrade: %+v (vuln and site eol resolve, OS stays)", sum)
	}
}

func siteID(t *testing.T, pool *pgxpool.Pool, key string) int64 {
	var id int64
	if err := pool.QueryRow(context.Background(), `SELECT id FROM sites WHERE key = $1`, key).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSealChannels(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	box, _ := secrets.New(bytes.Repeat([]byte{5}, 32))
	plain := `{"bot_token": "123456789:AAEhBOweik6ad9r_QXMENQjcrGbqCr4K-ra", "chat_id": "-100"}`
	already, _ := box.Seal(secrets.ChannelConfig, []byte(plain))
	exec(t, pool, `INSERT INTO alert_channels (name, type, config) VALUES ('old', 'telegram', $1), ('new', 'telegram', $2)`, plain, string(already))

	if n, err := SealChannels(ctx, pool, box); err != nil || n != 1 {
		t.Fatalf("first run sealed %d (%v), want 1: only the plaintext row", n, err)
	}
	if n, err := SealChannels(ctx, pool, box); err != nil || n != 0 {
		t.Errorf("second run sealed %d (%v), want 0", n, err)
	}
	var stored string
	pool.QueryRow(ctx, `SELECT config::text FROM alert_channels WHERE name = 'old'`).Scan(&stored)
	if strings.Contains(stored, "AAEh") {
		t.Fatalf("still plaintext: %s", stored)
	}
	if _, err := notify.FromStored(box, "telegram", json.RawMessage(stored)); err != nil {
		t.Errorf("sealed config doesn't open: %v", err)
	}
	other, _ := secrets.New(bytes.Repeat([]byte{6}, 32))
	if _, err := notify.FromStored(other, "telegram", json.RawMessage(stored)); err == nil || !strings.Contains(err.Error(), box.ID()) {
		t.Errorf("wrong key: err = %v, want one naming key %s", err, box.ID())
	}
}
