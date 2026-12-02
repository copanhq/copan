// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"

	"github.com/copanhq/copan/internal/server/auth"
	"github.com/copanhq/copan/internal/server/checks"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/db/dbtest"
	"github.com/copanhq/copan/internal/server/scope"
	"github.com/copanhq/copan/internal/server/secrets"
	"github.com/copanhq/copan/internal/server/vulns"
)

const password = "correct horse battery"

func TestMain(m *testing.M) {
	auth.Cost = bcrypt.MinCost // bcrypt at production cost makes this suite take minutes
	os.Exit(m.Run())
}

type env struct {
	t    *testing.T
	pool *pgxpool.Pool
	srv  *httptest.Server
	api  *API
	// Users whose email starts with "scoped" see only these sites.
	scoped []int64
}

func setup(t *testing.T) *env {
	t.Helper()
	pool := dbtest.New(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	au := auth.New(pool, false, log)
	e := &env{t: t, pool: pool}
	box, _ := secrets.New(bytes.Repeat([]byte{3}, 32))
	a := &API{Pool: pool, Auth: au, Log: log, PublicURL: "https://monitor.example.com", Secrets: box,
		ScopeFor: func(_ context.Context, u auth.User) (scope.Scope, error) {
			if strings.HasPrefix(u.Email, "scoped") {
				return scope.Sites(e.scoped...), nil
			}
			return scope.All(), nil
		}}
	r := chi.NewRouter()
	r.Mount("/api", au.Sessions.LoadAndSave(a.Handler()))
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	e.srv, e.api = srv, a
	e.user("admin@example.com", "admin")
	e.user("viewer@example.com", "viewer")
	return e
}

func (e *env) user(email, role string) int64 {
	e.t.Helper()
	hash, err := auth.HashPassword(password)
	if err != nil {
		e.t.Fatal(err)
	}
	u, err := db.New(e.pool).CreateUser(context.Background(), db.CreateUserParams{Email: email, PasswordHash: hash, Role: role})
	if err != nil {
		e.t.Fatal(err)
	}
	return u.ID
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.pool.Exec(context.Background(), sql, args...); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
}

func (e *env) count(sql string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// client is a browser: a cookie jar and JSON helpers.
type client struct {
	e    *env
	http *http.Client
}

func (e *env) client() *client {
	jar, _ := cookiejar.New(nil)
	return &client{e: e, http: &http.Client{Jar: jar}}
}

func (c *client) do(method, path string, body any, headers ...string) (int, []byte) {
	c.e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.e.srv.URL+"/api"+path, rd)
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func (c *client) login(email string) *client {
	c.e.t.Helper()
	if code, body := c.do("POST", "/auth/login", map[string]string{"email": email, "password": password}); code != 200 {
		c.e.t.Fatalf("login %s: %d %s", email, code, body)
	}
	return c
}

func (c *client) get(path string, v any) {
	c.e.t.Helper()
	code, body := c.do("GET", path, nil)
	if code != 200 {
		c.e.t.Fatalf("GET %s: %d %s", path, code, body)
	}
	if err := json.Unmarshal(body, v); err != nil {
		c.e.t.Fatalf("GET %s: %v in %s", path, err, body)
	}
}

func TestLoginAndSessions(t *testing.T) {
	e := setup(t)
	c := e.client()

	if code, _ := c.do("GET", "/overview", nil); code != 401 {
		t.Errorf("no session: %d", code)
	}
	for _, creds := range []map[string]string{
		{"email": "admin@example.com", "password": "wrong password"},
		{"email": "nobody@example.com", "password": password},
	} {
		code, body := c.do("POST", "/auth/login", creds)
		if code != 401 || !strings.Contains(string(body), "wrong email or password") {
			t.Errorf("bad login %v: %d %s (same message whether or not the account exists)", creds, code, body)
		}
	}

	c.login(" ADMIN@example.com ")
	var me auth.User
	c.get("/auth/me", &me)
	if me.Email != "admin@example.com" || me.Role != "admin" {
		t.Errorf("me = %+v", me)
	}

	if code, _ := c.do("POST", "/auth/logout", nil); code != 204 {
		t.Errorf("logout: %d", code)
	}
	if code, _ := c.do("GET", "/auth/me", nil); code != 401 {
		t.Errorf("after logout: %d", code)
	}

	// A disabled user loses access on the next request.
	v := e.client().login("viewer@example.com")
	e.exec(`UPDATE users SET disabled = true WHERE email = 'viewer@example.com'`)
	if code, _ := v.do("GET", "/auth/me", nil); code != 401 {
		t.Errorf("disabled user: %d", code)
	}
	if code, _ := e.client().do("POST", "/auth/login", map[string]string{"email": "viewer@example.com", "password": password}); code != 401 {
		t.Errorf("disabled login: %d", code)
	}
}

func TestLoginRateLimit(t *testing.T) {
	e := setup(t)
	c := e.client()
	bad := map[string]string{"email": "admin@example.com", "password": "wrong password"}
	for range 10 {
		c.do("POST", "/auth/login", bad)
	}
	if code, _ := c.do("POST", "/auth/login", map[string]string{"email": "admin@example.com", "password": password}); code != 429 {
		t.Errorf("after 10 failures, even the right password: %d, want 429", code)
	}
	// Other accounts aren't locked out by it.
	if code, _ := c.do("POST", "/auth/login", map[string]string{"email": "viewer@example.com", "password": password}); code != 200 {
		t.Errorf("other account: %d", code)
	}
}

func TestCSRF(t *testing.T) {
	e := setup(t)
	c := e.client().login("admin@example.com")
	body := map[string]string{"name": "x"}
	if code, _ := c.do("POST", "/servers", body, "Sec-Fetch-Site", "cross-site"); code != 403 {
		t.Errorf("cross-site fetch: %d", code)
	}
	if code, _ := c.do("POST", "/servers", body, "Origin", "https://evil.example"); code != 403 {
		t.Errorf("foreign origin: %d", code)
	}
	if code, b := c.do("POST", "/servers", body, "Sec-Fetch-Site", "same-origin"); code != 201 {
		t.Errorf("same origin: %d %s", code, b)
	}
	if code, b := c.do("POST", "/servers", body, "Origin", e.srv.URL); code != 201 {
		t.Errorf("matching origin: %d %s", code, b)
	}
	if code, _ := c.do("GET", "/servers", nil, "Sec-Fetch-Site", "cross-site"); code != 200 {
		t.Errorf("GET isn't state-changing: %d", code)
	}
}

func TestRoles(t *testing.T) {
	e := setup(t)
	v := e.client().login("viewer@example.com")
	for _, r := range [][2]string{{"POST", "/servers"}, {"DELETE", "/servers/1"}, {"GET", "/channels"}, {"POST", "/channels"}, {"GET", "/users"}, {"POST", "/users"}} {
		if code, _ := v.do(r[0], r[1], map[string]string{}); code != 403 {
			t.Errorf("viewer %s %s: %d", r[0], r[1], code)
		}
	}
	var out any
	for _, p := range []string{"/overview", "/servers", "/sites", "/alerts", "/vulns", "/eol", "/packages?q=la"} {
		v.get(p, &out) // viewers can read everything else
	}
}

func seedFleet(e *env) (server, site int64) {
	ctx := context.Background()
	now := time.Now()
	e.pool.QueryRow(ctx, `INSERT INTO servers (name, hostname, token_hash, last_seen_at, agent_version, host, host_at)
		VALUES ('web-01', 'web-01.internal', 'x', $1, '1.0.0', $2, $1) RETURNING id`, now,
		`{"hostname": "web-01", "kernel": "6.8.0", "os": {"prettyName": "Ubuntu 24.04"}, "services": [{"unit": "nginx.service", "active": "active", "sub": "running"}]}`).Scan(&server)
	e.exec(`INSERT INTO servers (name, token_hash, last_seen_at) VALUES ('web-silent', 'y', $1)`, now.Add(-time.Hour))
	e.exec(`INSERT INTO servers (name) VALUES ('web-new')`)
	e.pool.QueryRow(ctx, `INSERT INTO sites (server_id, key, domains, path, stack, runtime, framework_version, detail, seen_at)
		VALUES ($1, '/var/www/shop', '{shop.example.com}', '/var/www/shop', 'laravel', '{"php": "7.4"}', '8.83.27', '{"backends": [{"addr": "unix:/x.sock"}]}', $2) RETURNING id`, server, now).Scan(&site)
	for i := range 5 {
		at := now.Add(-time.Duration(i) * time.Minute)
		e.exec(`INSERT INTO metrics (time, server_id, name, tag, value) VALUES ($1, $2, 'cpu.usage_pct', '', 40), ($1, $2, 'disk.used_pct', '/', 88), ($1, $2, 'disk.used_pct', '/var', 20), ($1, $2, 'mem.used_pct', '', 55)`, at, server)
	}
	e.exec(`INSERT INTO packages (purl, ecosystem, name, version) VALUES ('pkg:composer/laravel/framework@8.83.27', 'composer', 'laravel/framework', '8.83.27')`)
	e.exec(`INSERT INTO site_packages (site_id, package_id, direct, dev) SELECT $1, id, true, false FROM packages`, site)
	e.exec(`INSERT INTO vulns (id, aliases, summary, severity, cvss_score, url, fetched_at) VALUES ('GHSA-x', '{CVE-2024-1}', 'bad bug', 'critical', 9.8, 'https://x.example', now())`)
	e.exec(`INSERT INTO package_vulns (package_id, vuln_id, fixed_in) SELECT id, 'GHSA-x', '{8.83.28}'::text[] FROM packages`)
	e.exec(`INSERT INTO eol_cycles (product, cycle, eol_from, is_eol, latest, release_date, fetched_at) VALUES ('php', '7.4', '2022-11-28', true, '7.4.33', '2019-11-28', now())`)
	e.exec(`INSERT INTO checks (target, type, status, message, checked_at) VALUES ('shop.example.com', 'uptime', 'fail', 'HTTP 502', now())`)
	e.exec(`INSERT INTO check_runs (time, check_id, status, latency_ms) SELECT now() - interval '1 minute', id, 'fail', 120 FROM checks`)
	e.exec(`INSERT INTO alerts (rule, subject, severity, title, server_id, opened_at, last_seen_at) VALUES ('site_down', 'check:1', 'critical', 'Site down', $1, now(), now())`, server)
	return server, site
}

func TestReadAPI(t *testing.T) {
	e := setup(t)
	server, site := seedFleet(e)
	c := e.client().login("viewer@example.com")

	var o struct {
		Servers struct{ Total, Online, Silent, Pending int }
		Sites   int
		Alerts  map[string]int
		Vulns   struct{ Critical, High, Packages int }
		EOL     struct{ Ended, Soon int }
		Uptime  struct{ Up, Down, Total int }
		List    []serverSummary `json:"server_list"`
	}
	c.get("/overview", &o)
	if o.Servers.Total != 3 || o.Servers.Online != 1 || o.Servers.Silent != 1 || o.Servers.Pending != 1 || o.Sites != 1 ||
		o.Alerts["critical"] != 1 || o.Vulns.Critical != 1 || o.Vulns.Packages != 1 || o.EOL.Ended != 1 || o.Uptime.Down != 1 {
		t.Errorf("overview = %+v", o)
	}
	var web01 serverSummary
	for _, s := range o.List {
		if s.ID == server {
			web01 = s
		}
	}
	if web01.Disk == nil || *web01.Disk != 88 || web01.CPU == nil || *web01.CPU != 40 || web01.Critical != 1 {
		t.Errorf("summary = %+v (disk must be the fullest mount)", web01)
	}
	if web01.Fail2ban != "" {
		t.Errorf("fail2ban without host.fail2ban = %q, want \"\"", web01.Fail2ban)
	}

	// Stored as protojson: empty jails is omitted, not [].
	for f2b, want := range map[string]string{
		`{"version": "1.0.2", "active": "active", "unitFileState": "enabled", "jails": ["sshd"]}`:     "on",
		`{"version": "1.0.2", "active": "active", "unitFileState": "enabled"}`:                        "no_jails",
		`{"version": "0.11.2", "active": "inactive", "unitFileState": "disabled", "jails": ["sshd"]}`: "off",
		`{"version": "1.0.2", "active": "failed", "jails": ["sshd"]}`:                                 "off",
		`{"jails": ["sshd"]}`: "unknown",
	} {
		e.exec(`UPDATE servers SET host = jsonb_set(host, '{fail2ban}', $2::jsonb) WHERE id = $1`, server, f2b)
		var list []serverSummary
		c.get("/servers", &list)
		for _, s := range list {
			if s.ID == server && (s.Fail2ban != want || s.Fail2banVer != fixtureVersion(f2b)) {
				t.Errorf("fail2ban %s: summary %q %q, want %q", f2b, s.Fail2ban, s.Fail2banVer, want)
			}
		}
	}
	e.exec(`UPDATE servers SET host = host - 'fail2ban' WHERE id = $1`, server)

	var sd struct {
		Host struct {
			Kernel   string
			Services []struct{ Unit string }
		}
		Sites  []siteRow
		Alerts []alertView
		EOL    []eolView
	}
	e.exec(`UPDATE servers SET host = host || '{"openssl": {"name": "openssl", "version": "1.1.1f", "package": "libssl1.1 1.1.1f-1ubuntu2.24"}}' WHERE id = $1`, server)
	e.exec(`INSERT INTO eol_cycles (product, cycle, eol_from, is_eol, latest, release_date, fetched_at) VALUES ('openssl', '1.1.1', '2023-09-11', true, '1.1.1w', '2018-09-11', now())`)
	c.get(fmt.Sprintf("/servers/%d", server), &sd)
	if sd.Host.Kernel != "6.8.0" || len(sd.Host.Services) != 1 || len(sd.Sites) != 1 || len(sd.Alerts) != 1 {
		t.Errorf("server detail = %+v", sd)
	}
	if len(sd.EOL) != 1 || sd.EOL[0].Component != "OpenSSL 1.1.1" || sd.EOL[0].Status != "eol" || sd.EOL[0].Latest != "1.1.1w" || sd.EOL[0].Package != "libssl1.1 1.1.1f-1ubuntu2.24" {
		t.Errorf("server eol = %+v", sd.EOL)
	}
	if code, _ := c.do("GET", "/servers/99999", nil); code != 404 {
		t.Errorf("missing server: %d", code)
	}

	var ms struct {
		Bucket string
		Series map[string][]struct {
			T   time.Time
			Tag string
			V   float64
		}
	}
	c.get(fmt.Sprintf("/servers/%d/metrics?range=1h&names=cpu.usage_pct,disk.used_pct", server), &ms)
	tags := map[string]bool{}
	for _, p := range ms.Series["disk.used_pct"] {
		tags[p.Tag] = true
	}
	if ms.Bucket != "1 minute" || len(ms.Series["cpu.usage_pct"]) == 0 || !tags["/"] || !tags["/var"] {
		t.Errorf("metrics = %+v", ms)
	}

	var sites []siteRow
	c.get("/sites", &sites)
	if len(sites) != 1 || sites[0].Uptime != "fail" || sites[0].Critical != 1 || sites[0].EOL != "eol" || sites[0].Runtime["php"] != "7.4" {
		t.Errorf("sites = %+v", sites)
	}
	var det struct {
		Checks   []db.Check
		Packages []struct {
			Name  string
			Vulns int
		}
		Vulns []struct {
			ID      string
			FixedIn []string `json:"fixed_in"`
		}
		EOL []eolView
	}
	c.get(fmt.Sprintf("/sites/%d", site), &det)
	if len(det.Checks) != 1 || len(det.Packages) != 1 || det.Packages[0].Vulns != 1 || len(det.Vulns) != 1 || det.Vulns[0].ID != "CVE-2024-1" || det.Vulns[0].FixedIn[0] != "8.83.28" || det.EOL[0].Status != "eol" {
		t.Errorf("site detail = %+v", det)
	}

	var runs struct {
		Points []checkRunPoint
	}
	c.get("/checks/1/runs?range=1h", &runs)
	if len(runs.Points) != 1 || runs.Points[0].Fails != 1 || runs.Points[0].LatencyMs == nil || *runs.Points[0].LatencyMs != 120 {
		t.Errorf("runs = %+v", runs)
	}
	// A bucket of only timed-out runs has no latency: null, not a scan error.
	e.exec(`INSERT INTO check_runs (time, check_id, status) VALUES (now() - interval '10 minutes', 1, 'fail')`)
	runs.Points = nil
	c.get("/checks/1/runs?range=1h", &runs)
	if len(runs.Points) != 2 || runs.Points[0].LatencyMs != nil || runs.Points[0].Fails != 1 || runs.Points[1].LatencyMs == nil {
		t.Errorf("runs with a timeout = %+v", runs)
	}

	var names []struct{ Ecosystem, Name string }
	c.get("/packages?q=larav", &names)
	if len(names) != 1 || names[0].Name != "laravel/framework" {
		t.Errorf("search = %+v", names)
	}
	var usage []db.PackageUsageRow
	c.get("/packages?name=laravel/framework", &usage)
	if len(usage) != 1 || usage[0].Vulns != 1 {
		t.Errorf("usage = %+v", usage)
	}
}

// The list's total must match the site page with dev hidden (the page's
// default); critical/high count only direct dependencies, which alert.
func TestSitesVulnCounts(t *testing.T) {
	e := setup(t)
	_, site := seedFleet(e) // direct critical GHSA-x on laravel/framework
	e.exec(`INSERT INTO packages (purl, ecosystem, name, version) VALUES
		('pkg:composer/guzzlehttp/psr7@1.8.0', 'composer', 'guzzlehttp/psr7', '1.8.0'),
		('pkg:composer/monolog/monolog@2.0.0', 'composer', 'monolog/monolog', '2.0.0'),
		('pkg:composer/phpunit/phpunit@9.0.0', 'composer', 'phpunit/phpunit', '9.0.0')`)
	e.exec(`INSERT INTO site_packages (site_id, package_id, direct, dev)
		SELECT $1, id, name <> 'guzzlehttp/psr7', name = 'phpunit/phpunit' FROM packages WHERE name <> 'laravel/framework'`, site)
	e.exec(`INSERT INTO vulns (id, severity, fetched_at) VALUES
		('GHSA-trans', 'critical', now()), ('GHSA-med', 'medium', now()), ('GHSA-dev', 'high', now())`)
	e.exec(`INSERT INTO package_vulns (package_id, vuln_id)
		SELECT id, CASE name WHEN 'guzzlehttp/psr7' THEN 'GHSA-trans' WHEN 'monolog/monolog' THEN 'GHSA-med' ELSE 'GHSA-dev' END
		FROM packages WHERE name <> 'laravel/framework'`)

	c := e.client().login("viewer@example.com")
	var sites []siteRow
	c.get("/sites", &sites)
	var det struct {
		Vulns []struct {
			ID  string
			Dev bool
		}
	}
	c.get(fmt.Sprintf("/sites/%d", site), &det)
	nonDev := 0
	for _, v := range det.Vulns {
		if !v.Dev {
			nonDev++
		}
	}
	// The site API still returns dev vulnerabilities: the page's switch shows them.
	if len(sites) != 1 || sites[0].Critical != 1 || sites[0].High != 0 || sites[0].Vulns != 3 || len(det.Vulns) != 4 || nonDev != sites[0].Vulns {
		t.Errorf("sites = %+v, detail vulns = %+v", sites, det.Vulns)
	}
}

func TestSiteDeploys(t *testing.T) {
	e := setup(t)
	_, site := seedFleet(e)
	c := e.client().login("viewer@example.com")
	ctx := context.Background()

	var ids [3]int64
	for i := range ids {
		e.pool.QueryRow(ctx, `INSERT INTO deploys (site_id, detected_at, old_hash, new_hash) VALUES ($1, $2, $3, $4) RETURNING id`,
			site, time.Now().Add(time.Duration(i-3)*time.Hour), fmt.Sprint("h", i), fmt.Sprint("h", i+1)).Scan(&ids[i])
	}
	pkg := func(eco, name, version string) {
		e.exec(`INSERT INTO packages (purl, ecosystem, name, version) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
			"pkg:"+eco+"/"+name+"@"+version, eco, name, version)
	}
	change := func(deploy int64, eco, name, version, kind string, direct bool) {
		pkg(eco, name, version)
		e.exec(`INSERT INTO deploy_changes (deploy_id, package_id, change, direct, dev)
			SELECT $1, id, $2, $3, false FROM packages WHERE purl = $4`, deploy, kind, direct, "pkg:"+eco+"/"+name+"@"+version)
	}
	newest := ids[2]
	change(newest, "composer", "laravel/framework", "8.83.27", "removed", true)
	change(newest, "composer", "laravel/framework", "8.83.28", "added", true)
	change(newest, "composer", "guzzlehttp/guzzle", "7.8.0", "removed", false)
	change(newest, "composer", "symfony/console", "7.1.0", "added", false)
	// Two versions side by side before and after: not paired.
	change(newest, "npm", "lodash", "3.10.1", "removed", false)
	change(newest, "npm", "lodash", "4.17.20", "removed", false)
	change(newest, "npm", "lodash", "3.10.2", "added", false)
	change(newest, "npm", "lodash", "4.17.21", "added", false)

	type page struct {
		Deploys    []deployView
		NextBefore *int64 `json:"next_before"`
	}
	var p1 page
	c.get(fmt.Sprintf("/sites/%d/deploys?limit=2", site), &p1)
	if len(p1.Deploys) != 2 || p1.Deploys[0].ID != newest || p1.Deploys[1].ID != ids[1] || p1.NextBefore == nil || *p1.NextBefore != ids[1] {
		t.Fatalf("page 1 = %+v", p1)
	}
	d := p1.Deploys[0]
	str := func(cs []pkgChange) []string {
		out := []string{}
		for _, c := range cs {
			out = append(out, fmt.Sprintf("%s %s %s>%s %t", c.Ecosystem, c.Name, c.From, c.To, c.Direct))
		}
		return out
	}
	if got, want := str(d.Bumped), []string{"composer laravel/framework 8.83.27>8.83.28 true"}; !slices.Equal(got, want) {
		t.Errorf("bumped = %q, want %q", got, want)
	}
	if got, want := str(d.Added), []string{"composer symfony/console >7.1.0 false", "npm lodash >3.10.2 false", "npm lodash >4.17.21 false"}; !slices.Equal(got, want) {
		t.Errorf("added = %q, want %q", got, want)
	}
	if got, want := str(d.Removed), []string{"composer guzzlehttp/guzzle 7.8.0> false", "npm lodash 3.10.1> false", "npm lodash 4.17.20> false"}; !slices.Equal(got, want) {
		t.Errorf("removed = %q, want %q", got, want)
	}
	if o := p1.Deploys[1]; o.OldHash != "h1" || o.NewHash != "h2" || len(o.Bumped)+len(o.Added)+len(o.Removed) != 0 || o.Bumped == nil {
		t.Errorf("deploy without changes = %+v (lists must be empty, not null)", o)
	}

	var p2 page
	c.get(fmt.Sprintf("/sites/%d/deploys?limit=2&before=%d", site, *p1.NextBefore), &p2)
	if len(p2.Deploys) != 1 || p2.Deploys[0].ID != ids[0] || p2.NextBefore != nil {
		t.Errorf("page 2 = %+v", p2)
	}

	for path, want := range map[string]int{
		"/sites/99999/deploys":                           404,
		fmt.Sprintf("/sites/%d/deploys?limit=0", site):   400,
		fmt.Sprintf("/sites/%d/deploys?limit=101", site): 400,
		fmt.Sprintf("/sites/%d/deploys?before=x", site):  400,
	} {
		if code, body := c.do("GET", path, nil); code != want {
			t.Errorf("GET %s: %d %s, want %d", path, code, body, want)
		}
	}
}

func TestVulnHistoryAndFixedStats(t *testing.T) {
	e := setup(t)
	_, site := seedFleet(e)
	c := e.client().login("viewer@example.com")
	now := time.Now()
	ago := func(days float64) time.Time { return now.Add(-time.Duration(days * 24 * float64(time.Hour))) }

	e.exec(`INSERT INTO vulns (id, aliases, severity, fetched_at, withdrawn_at) VALUES
		('PHSA-y', '{CVE-2024-1}', 'critical', now(), NULL), ('GHSA-c', '{}', 'high', now(), NULL),
		('GHSA-d', '{}', 'critical', now(), NULL), ('GHSA-e', '{}', 'critical', now(), NULL),
		('GHSA-f', '{}', 'critical', now(), NULL), ('GHSA-g', '{}', 'low', now(), NULL),
		('GHSA-h', '{}', 'critical', now(), NULL), ('GHSA-i', '{}', 'critical', now(), now()),
		('GHSA-j', '{}', 'critical', now(), NULL)`)
	// row inserts one exposure of the seeded laravel package; closed < 0: open.
	row := func(vuln string, opened, closed float64, reason string, backfilled, dev bool) {
		var cl *time.Time
		var re *string
		if closed >= 0 {
			t := ago(closed)
			cl, re = &t, &reason
		}
		e.exec(`INSERT INTO site_vulns (site_id, vuln_id, package_id, direct, dev, opened_at, closed_at, close_reason, backfilled)
			VALUES ($1, $2, 1, true, $3, $4, $5, $6, $7)`, site, vuln, dev, ago(opened), cl, re, backfilled)
	}
	// Fixed: CVE-2024-1 through two advisories and a bump that stayed
	// vulnerable, open 10 days in all; and a backfilled one (no known start).
	row("GHSA-x", 10, 8, "upgraded", false, false)
	row("GHSA-x", 8, 2, "upgraded", false, false)
	row("PHSA-y", 9, 3, "removed", false, false)
	row("GHSA-c", 40, 5, "removed", true, false)
	// Not fixed: still open after a bump; withdrawn; fixed before the
	// window; low; dev; advisory since withdrawn; site gone.
	row("GHSA-d", 20, 0.5, "upgraded", false, false)
	row("GHSA-d", 0.5, -1, "", false, false)
	row("GHSA-e", 20, 6, "withdrawn", false, false)
	row("GHSA-f", 60, 40, "upgraded", false, false)
	row("GHSA-g", 20, 2, "upgraded", false, false)
	row("GHSA-h", 20, 2, "upgraded", false, true)
	row("GHSA-i", 20, 2, "upgraded", false, false)
	row("GHSA-j", 20, 4, "site_gone", false, false)

	var o struct {
		Vulns struct {
			Fixed30d         int      `json:"fixed_30d"`
			MedianFixSeconds *float64 `json:"median_fix_seconds"`
		}
	}
	c.get("/overview", &o)
	if o.Vulns.Fixed30d != 2 || o.Vulns.MedianFixSeconds == nil || *o.Vulns.MedianFixSeconds != 8*24*3600 {
		t.Errorf("fixed = %d, median = %v; want 2 and 8 days", o.Vulns.Fixed30d, o.Vulns.MedianFixSeconds)
	}

	var h struct{ Exposures []exposureView }
	c.get(fmt.Sprintf("/sites/%d/vulns/history?days=30", site), &h)
	if len(h.Exposures) != 11 {
		t.Fatalf("history rows = %d, want 11 (all but the one closed 40 days ago)", len(h.Exposures))
	}
	if first := h.Exposures[0]; first.OSVID != "GHSA-d" || first.ClosedAt != nil {
		t.Errorf("first row = %+v, want the open one", first)
	}
	if second := h.Exposures[1]; second.OSVID != "GHSA-d" || second.CloseReason != "upgraded" {
		t.Errorf("second row = %+v, want the latest closed", second)
	}
	for _, x := range h.Exposures {
		if x.OSVID == "PHSA-y" && (x.Vuln != "CVE-2024-1" || x.CloseReason != "removed") {
			t.Errorf("PHSA-y row = %+v", x)
		}
		if x.OSVID == "GHSA-c" && !x.Backfilled {
			t.Errorf("GHSA-c not marked backfilled")
		}
	}
	c.get(fmt.Sprintf("/sites/%d/vulns/history?days=1", site), &h)
	if len(h.Exposures) != 2 {
		t.Errorf("history for 1 day = %d rows, want 2", len(h.Exposures))
	}

	for path, want := range map[string]int{
		"/sites/99999/vulns/history":                          404,
		fmt.Sprintf("/sites/%d/vulns/history?days=0", site):   400,
		fmt.Sprintf("/sites/%d/vulns/history?days=366", site): 400,
	} {
		if code, _ := c.do("GET", path, nil); code != want {
			t.Errorf("GET %s: %d, want %d", path, code, want)
		}
	}
}

func TestMutes(t *testing.T) {
	e := setup(t)
	server, shop := seedFleet(e)
	var crm int64
	e.pool.QueryRow(context.Background(), `INSERT INTO sites (server_id, key, domains, path, stack, seen_at)
		VALUES ($1, '/var/www/crm', '{crm.example.com}', '/var/www/crm', 'laravel', now()) RETURNING id`, server).Scan(&crm)
	e.exec(`INSERT INTO site_packages (site_id, package_id, direct, dev) SELECT $1, id, true, false FROM packages`, crm)
	admin := e.client().login("admin@example.com")
	viewer := e.client().login("viewer@example.com")

	// sites lists, for each vulnerability, the affected site ids and which are muted.
	sites := func(c *client, query string) []string {
		t.Helper()
		var groups []vulns.VulnGroup
		c.get("/vulns"+query, &groups)
		out := []string{}
		for _, g := range groups {
			for _, a := range g.Sites {
				s := fmt.Sprintf("%s %d", g.ID, a.SiteID)
				if a.Muted != nil {
					s += fmt.Sprintf(" muted fleet=%t", a.Muted.Fleet)
				}
				out = append(out, s)
			}
		}
		return out
	}
	critical := func() int {
		t.Helper()
		var o struct{ Vulns struct{ Critical int } }
		viewer.get("/overview", &o)
		return o.Vulns.Critical
	}
	both := []string{fmt.Sprint("CVE-2024-1 ", shop), fmt.Sprint("CVE-2024-1 ", crm)}
	if got := sites(viewer, ""); !slices.Equal(got, both) {
		t.Fatalf("before muting: %q", got)
	}

	post := func(c *client, body map[string]any) (int, string) {
		t.Helper()
		code, b := c.do("POST", "/mutes", body)
		return code, string(b)
	}
	ok := map[string]any{"vuln": "CVE-2024-1", "site_id": shop, "justification": "vulnerable_code_not_in_execute_path", "note": "queue worker disabled on this site"}
	with := func(k string, v any) map[string]any {
		m := maps.Clone(ok)
		m[k] = v
		return m
	}
	if code, _ := post(viewer, ok); code != 403 {
		t.Errorf("viewer muted: %d", code)
	}
	for name, tc := range map[string]struct {
		body map[string]any
		code int
	}{
		"unknown vuln":   {with("vuln", "CVE-1999-0"), 400},
		"bad reason":     {with("justification", "because"), 400},
		"no note":        {with("note", "  "), 400},
		"expiry in past": {with("expires_at", time.Now().Add(-time.Hour)), 400},
		"unknown site":   {with("site_id", 99999), 404},
		"unknown field":  {with("scope", "all"), 400},
	} {
		if code, body := post(admin, tc.body); code != tc.code {
			t.Errorf("%s: %d %s, want %d", name, code, body, tc.code)
		}
	}

	// Muted on shop by its advisory id: stored as the CVE, so it applies.
	if code, body := post(admin, with("vuln", "GHSA-x")); code != 201 {
		t.Fatalf("mute shop: %d %s", code, body)
	}
	if code, _ := post(admin, ok); code != 409 {
		t.Errorf("second mute of the same site: %d, want 409", code)
	}
	if got, want := sites(viewer, ""), []string{fmt.Sprint("CVE-2024-1 ", crm)}; !slices.Equal(got, want) {
		t.Errorf("shop muted: %q, want %q", got, want)
	}
	if got, want := sites(viewer, "?muted=include"), []string{fmt.Sprint("CVE-2024-1 ", shop, " muted fleet=false"), fmt.Sprint("CVE-2024-1 ", crm)}; !slices.Equal(got, want) {
		t.Errorf("shop muted, muted included: %q, want %q", got, want)
	}
	if n := critical(); n != 1 {
		t.Errorf("overview critical = %d, want 1 (crm)", n)
	}

	// Fleet-wide, for an hour: gone everywhere; shop keeps its own mute.
	if code, body := post(admin, map[string]any{"vuln": "CVE-2024-1", "justification": "risk_accepted", "note": "patch window Friday",
		"expires_at": time.Now().Add(time.Hour)}); code != 201 {
		t.Fatalf("fleet mute: %d %s", code, body)
	}
	if got := sites(viewer, ""); len(got) != 0 {
		t.Errorf("fleet-muted: %q", got)
	}
	if got, want := sites(viewer, "?muted=include"), []string{fmt.Sprint("CVE-2024-1 ", shop, " muted fleet=false"), fmt.Sprint("CVE-2024-1 ", crm, " muted fleet=true")}; !slices.Equal(got, want) {
		t.Errorf("fleet-muted, muted included: %q, want %q", got, want)
	}
	if n := critical(); n != 0 {
		t.Errorf("overview critical = %d, want 0", n)
	}

	// The fleet mute expires.
	e.exec(`UPDATE vuln_mutes SET expires_at = now() - interval '1 second' WHERE site_id IS NULL`)
	if got, want := sites(viewer, ""), []string{fmt.Sprint("CVE-2024-1 ", crm)}; !slices.Equal(got, want) {
		t.Errorf("after expiry: %q, want %q", got, want)
	}

	var list []muteView
	viewer.get("/mutes", &list)
	if len(list) != 1 || list[0].Vuln != "CVE-2024-1" || list[0].Site != "shop.example.com" || list[0].CreatedBy != "admin@example.com" || !list[0].Active {
		t.Errorf("active mutes = %+v", list)
	}
	viewer.get("/mutes?all=1", &list)
	if len(list) != 2 || list[0].Active || list[0].SiteID != nil {
		t.Errorf("all mutes = %+v (newest, the expired fleet one, first)", list)
	}

	// Ended: the record stays, the vulnerability is back on shop.
	path := fmt.Sprintf("/mutes/%d", list[1].ID)
	if code, _ := viewer.do("DELETE", path, nil); code != 403 {
		t.Errorf("viewer ended a mute: %d", code)
	}
	if code, _ := admin.do("DELETE", path, nil); code != 204 {
		t.Errorf("end mute: %d", code)
	}
	if code, _ := admin.do("DELETE", path, nil); code != 404 {
		t.Errorf("end an ended mute: %d, want 404", code)
	}
	if got := sites(viewer, ""); !slices.Equal(got, both) {
		t.Errorf("after ending: %q", got)
	}
	if n := e.count(`SELECT count(*) FROM vuln_mutes`); n != 2 {
		t.Errorf("mute rows = %d, want 2 (ended ones are kept)", n)
	}
}

func TestEnrollAndDeleteServer(t *testing.T) {
	e := setup(t)
	c := e.client().login("admin@example.com")
	code, body := c.do("POST", "/servers", map[string]string{"name": "web-09"})
	var r struct {
		ServerID int64  `json:"server_id"`
		Token    string `json:"token"`
		Command  string `json:"command"`
	}
	json.Unmarshal(body, &r)
	if code != 201 || !strings.HasPrefix(r.Token, "enroll_") ||
		r.Command != "curl -fsSL https://monitor.example.com/install.sh | sudo sh -s -- --server https://monitor.example.com --enroll "+r.Token {
		t.Errorf("%d %+v", code, r)
	}
	if code, _ := c.do("POST", "/servers", map[string]string{"name": "  "}); code != 400 {
		t.Errorf("blank name: %d", code)
	}
	if code, _ := c.do("DELETE", fmt.Sprintf("/servers/%d", r.ServerID), nil); code != 204 {
		t.Errorf("delete: %d", code)
	}
	if code, _ := c.do("DELETE", fmt.Sprintf("/servers/%d", r.ServerID), nil); code != 404 {
		t.Errorf("delete again: %d", code)
	}
}

func TestChannels(t *testing.T) {
	e := setup(t)
	c := e.client().login("admin@example.com")
	tg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"ok": true}`) }))
	defer tg.Close()
	const token = "123456789:AAEhBOweik6ad9r_QXMENQjcrGbqCr4K-ra"
	cfg := map[string]string{"bot_token": token, "chat_id": "-100", "api_url": tg.URL}

	code, body := c.do("POST", "/channels", map[string]any{"name": "ops", "type": "telegram", "config": cfg, "min_severity": "critical"})
	if code != 201 || strings.Contains(string(body), token) {
		t.Fatalf("add: %d %s (the response must not echo the config)", code, body)
	}
	var ch channelView
	json.Unmarshal(body, &ch)
	var stored string
	e.pool.QueryRow(context.Background(), `SELECT config::text FROM alert_channels WHERE id = $1`, ch.ID).Scan(&stored)
	if strings.Contains(stored, token) || !secrets.IsSealed(json.RawMessage(stored)) {
		t.Errorf("stored config is not sealed: %s", stored)
	}
	if code, b := c.do("POST", "/channels", map[string]any{"name": "ops", "type": "telegram", "config": cfg}); code != 409 {
		t.Errorf("duplicate: %d %s", code, b)
	}
	if code, b := c.do("POST", "/channels", map[string]any{"name": "bad", "type": "telegram", "config": map[string]string{"bot_token": "nope", "chat_id": "1"}}); code != 400 || !strings.Contains(string(b), "bot_token") {
		t.Errorf("bad config: %d %s", code, b)
	}
	if code, b := c.do("POST", "/channels", map[string]any{"name": "x", "type": "pager", "config": map[string]string{}}); code != 400 || !strings.Contains(string(b), "known: ") || !strings.Contains(string(b), "telegram") {
		t.Errorf("unknown type: %d %s", code, b)
	}

	code, body = c.do("GET", "/channels", nil)
	if code != 200 || strings.Contains(string(body), token) || strings.Contains(string(body), "config") {
		t.Errorf("list leaks config: %s", body)
	}
	code, body = c.do("POST", fmt.Sprintf("/channels/%d/test", ch.ID), nil)
	if code != 200 || !strings.Contains(string(body), `"ok":true`) {
		t.Errorf("test: %d %s", code, body)
	}
	off := false
	if code, b := c.do("PATCH", fmt.Sprintf("/channels/%d", ch.ID), map[string]any{"enabled": off}); code != 200 || !strings.Contains(string(b), `"enabled":false`) {
		t.Errorf("disable: %d %s", code, b)
	}

	// Edit: rename, severity, and a partial config that keeps the stored bot_token.
	path := fmt.Sprintf("/channels/%d", ch.ID)
	code, body = c.do("PATCH", path, map[string]any{"name": " oncall ", "min_severity": "warning", "config": map[string]string{"chat_id": "-200"}})
	if code != 200 || !strings.Contains(string(body), `"name":"oncall"`) || !strings.Contains(string(body), `"min_severity":"warning"`) || strings.Contains(string(body), token) {
		t.Errorf("edit: %d %s", code, body)
	}
	e.pool.QueryRow(context.Background(), `SELECT config::text FROM alert_channels WHERE id = $1`, ch.ID).Scan(&stored)
	plain, err := e.api.Secrets.Open(secrets.ChannelConfig, json.RawMessage(stored))
	if err != nil || !strings.Contains(string(plain), `"chat_id":"-200"`) || !strings.Contains(string(plain), token) {
		t.Errorf("edited config: %s %v", plain, err)
	}
	if code, b := c.do("PATCH", path, map[string]any{"config": map[string]string{"bot_token": "nope"}}); code != 400 || !strings.Contains(string(b), "bot_token") {
		t.Errorf("edit bad config: %d %s", code, b)
	}
	if code, b := c.do("PATCH", path, map[string]any{"min_severity": "info"}); code != 400 {
		t.Errorf("edit bad severity: %d %s", code, b)
	}
	c.do("POST", "/channels", map[string]any{"name": "other", "type": "telegram", "config": cfg})
	if code, b := c.do("PATCH", path, map[string]any{"name": "other"}); code != 409 {
		t.Errorf("rename onto existing: %d %s", code, b)
	}

	if code, _ := c.do("DELETE", path, nil); code != 204 {
		t.Errorf("delete: %d", code)
	}
}

func TestUsers(t *testing.T) {
	e := setup(t)
	c := e.client().login("admin@example.com")
	var me auth.User
	c.get("/auth/me", &me)

	if code, b := c.do("POST", "/users", map[string]string{"email": "new@example.com", "role": "viewer", "password": "short"}); code != 400 || !strings.Contains(string(b), "at least 10") {
		t.Errorf("short password: %d %s", code, b)
	}
	code, body := c.do("POST", "/users", map[string]string{"email": "New@Example.com", "role": "viewer", "password": password})
	if code != 201 || strings.Contains(string(body), "password") {
		t.Fatalf("add: %d %s (must not return the hash)", code, body)
	}
	if code, _ := c.do("POST", "/users", map[string]string{"email": "new@example.com", "role": "viewer", "password": password}); code != 409 {
		t.Errorf("duplicate: %d", code)
	}
	_, list := c.do("GET", "/users", nil)
	if strings.Contains(string(list), "password_hash") {
		t.Errorf("list leaks hashes: %s", list)
	}
	e.client().login("new@example.com") // can log in, email normalized

	// The last admin can't be demoted, disabled or removed; you can't remove yourself.
	self := fmt.Sprintf("/users/%d", me.ID)
	if code, b := c.do("PATCH", self, map[string]string{"role": "viewer"}); code != 400 || !strings.Contains(string(b), "last active admin") {
		t.Errorf("demote last admin: %d %s", code, b)
	}
	if code, _ := c.do("DELETE", self, nil); code != 400 {
		t.Errorf("remove self: %d", code)
	}
	second := e.user("admin2@example.com", "admin")
	if code, b := c.do("PATCH", fmt.Sprintf("/users/%d", second), map[string]any{"disabled": true}); code != 204 {
		t.Errorf("disable other admin: %d %s", code, b)
	}
	if code, b := c.do("PATCH", self, map[string]string{"role": "viewer"}); code != 400 {
		t.Errorf("demote: only one active admin left: %d %s", code, b)
	}

	// Change own password.
	if code, _ := c.do("POST", "/auth/password", map[string]string{"current": "nope nope nope", "new": "another long password"}); code != 400 {
		t.Errorf("wrong current: %d", code)
	}
	if code, b := c.do("POST", "/auth/password", map[string]string{"current": password, "new": "another long password"}); code != 204 {
		t.Errorf("change: %d %s", code, b)
	}
	if code, _ := e.client().do("POST", "/auth/login", map[string]string{"email": "admin@example.com", "password": "another long password"}); code != 200 {
		t.Errorf("login with new password: %d", code)
	}
}

func TestDNSApproval(t *testing.T) {
	e := setup(t)
	_, site := seedFleet(e)
	e.exec(`UPDATE servers SET host = host || '{"addrs": ["203.0.113.10"]}' WHERE name = 'web-01'`)
	var host, zone int64
	e.pool.QueryRow(context.Background(), `INSERT INTO checks (target, type, status, message, detail, checked_at)
		VALUES ('shop.example.com', 'dns', 'ok', '198.51.100.1', '{"records": {"A": ["198.51.100.1"]}}', now()) RETURNING id`).Scan(&host)
	e.pool.QueryRow(context.Background(), `INSERT INTO checks (target, type, status, message, checked_at)
		VALUES ('example.com', 'dns_zone', 'unknown', 'timeout', now()) RETURNING id`).Scan(&zone)
	e.exec(`INSERT INTO dns_baselines (check_id, records, approved_at) VALUES ($1, '{"A": ["203.0.113.10"]}', now() - interval '1 day')`, host)

	type view struct {
		CheckID      int64               `json:"check_id"`
		Records      map[string][]string `json:"records"`
		Approved     map[string][]string `json:"approved"`
		ApprovedBy   string              `json:"approved_by"`
		Ignore       bool                `json:"ignore_addresses"`
		Changes      []checks.DNSChange  `json:"changes"`
		HostingAddrs []string            `json:"hosting_addrs"`
	}
	var detail struct{ DNS []view }
	viewer := e.client().login("viewer@example.com")
	viewer.get(fmt.Sprintf("/sites/%d", site), &detail)
	if len(detail.DNS) != 2 {
		t.Fatalf("dns views = %+v", detail.DNS)
	}
	h := detail.DNS[0]
	if h.CheckID != host || len(h.Changes) != 1 || h.Changes[0].Set != "A" || !slices.Equal(h.HostingAddrs, []string{"203.0.113.10"}) {
		t.Errorf("host view = %+v", h)
	}
	if z := detail.DNS[1]; z.Approved != nil || len(z.Changes) != 0 {
		t.Errorf("zone without a baseline = %+v", z)
	}

	// Viewers can't approve; admins can, and the change disappears.
	if code, _ := viewer.do("POST", fmt.Sprintf("/checks/%d/dns/accept", host), nil); code != 403 {
		t.Errorf("viewer accept: %d", code)
	}
	admin := e.client().login("admin@example.com")
	code, body := admin.do("POST", fmt.Sprintf("/checks/%d/dns/accept", host), nil)
	var v view
	json.Unmarshal(body, &v)
	if code != 200 || len(v.Changes) != 0 || v.ApprovedBy != "admin@example.com" || !slices.Equal(v.Approved["A"], []string{"198.51.100.1"}) {
		t.Errorf("accept: %d %s", code, body)
	}
	// Nothing to accept for a check that recorded no records.
	if code, _ := admin.do("POST", fmt.Sprintf("/checks/%d/dns/accept", zone), nil); code != 409 {
		t.Errorf("accept without records: %d", code)
	}
	code, body = admin.do("PATCH", fmt.Sprintf("/checks/%d/dns", host), map[string]bool{"ignore_addresses": true})
	json.Unmarshal(body, &v)
	if code != 200 || !v.Ignore {
		t.Errorf("ignore addresses: %d %s", code, body)
	}
}

func TestSiteAppHealth(t *testing.T) {
	e := setup(t)
	_, site := seedFleet(e)
	c := e.client().login("viewer@example.com")
	var det struct {
		AppHealth *struct {
			Status     string
			Stale      bool
			FailedJobs *int64 `json:"failed_jobs"`
			QueueSize  *int64 `json:"queue_size"`
			Checks     []struct{ Name, Status string }
		} `json:"app_health"`
	}
	c.get(fmt.Sprintf("/sites/%d", site), &det)
	if det.AppHealth != nil {
		t.Fatalf("no health reported yet: app_health = %+v", det.AppHealth)
	}
	e.exec(`INSERT INTO app_health (site_id, url, status, checks, failed_jobs, checked_at, changed_at)
		VALUES ($1, 'http://127.0.0.1/h', 'warn', '[{"name": "queue", "status": "warn"}]', 4, now() - interval '10 minutes', now())`, site)
	c.get(fmt.Sprintf("/sites/%d", site), &det)
	h := det.AppHealth
	if h == nil || h.Status != "warn" || !h.Stale || h.FailedJobs == nil || *h.FailedJobs != 4 || h.QueueSize != nil || len(h.Checks) != 1 {
		t.Errorf("app_health = %+v", h)
	}
}

func TestOutdated(t *testing.T) {
	e := setup(t)
	server, shop := seedFleet(e) // shop: laravel/framework 8.83.27, direct
	var crm int64
	e.pool.QueryRow(context.Background(), `INSERT INTO sites (server_id, key, domains, path, stack, seen_at)
		VALUES ($1, '/var/www/crm', '{crm.example.com}', '/var/www/crm', 'laravel', now()) RETURNING id`, server).Scan(&crm)
	e.exec(`INSERT INTO packages (purl, ecosystem, name, version) VALUES
		('pkg:composer/laravel/framework@v11.31.0', 'composer', 'laravel/framework', 'v11.31.0'),
		('pkg:composer/phpunit/phpunit@10.5.0', 'composer', 'phpunit/phpunit', '10.5.0'),
		('pkg:composer/guzzlehttp/guzzle@7.9.2', 'composer', 'guzzlehttp/guzzle', '7.9.2'),
		('pkg:composer/psr/log@1.1.0', 'composer', 'psr/log', '1.1.0')`)
	e.exec(`INSERT INTO site_packages (site_id, package_id, direct, dev)
		SELECT $1::bigint, id, name <> 'psr/log', name = 'phpunit/phpunit' FROM packages WHERE version IN ('v11.31.0', '10.5.0', '7.9.2', '1.1.0')`, crm)
	e.exec(`INSERT INTO package_latest (ecosystem, name, latest, by_major, checked_at) VALUES
		('composer', 'laravel/framework', '12.3.0', '{"8": "8.83.29", "11": "11.46.1", "12": "12.3.0"}', now()),
		('composer', 'phpunit/phpunit', '11.5.0', '{"10": "10.5.40", "11": "11.5.0"}', now()),
		('composer', 'guzzlehttp/guzzle', '7.9.2', '{"7": "7.9.2"}', now()),
		('composer', 'psr/log', '3.0.2', '{"3": "3.0.2"}', now())`)
	c := e.client().login("viewer@example.com")

	var list []outdatedPackage
	c.get("/outdated", &list)
	if len(list) != 1 {
		t.Fatalf("outdated = %+v, want laravel/framework only (guzzle is current, phpunit is dev, psr/log transitive)", list)
	}
	fw := list[0]
	if fw.Name != "laravel/framework" || fw.Latest != "12.3.0" || fw.Using != 2 || fw.Major != 2 || len(fw.Sites) != 2 ||
		fw.Sites[0].SiteID != shop || fw.Sites[0].LatestSameMajor != "8.83.29" || fw.Sites[1].Version != "v11.31.0" || fw.Sites[1].Kind != "major" {
		t.Errorf("laravel/framework = %+v", fw)
	}
	c.get("/outdated?dev=1", &list)
	if len(list) != 2 || list[1].Name != "phpunit/phpunit" || !list[1].Sites[0].Dev {
		t.Errorf("with dev = %+v", list)
	}

	var det struct {
		Packages []struct {
			Name, Version   string
			Latest          string `json:"latest"`
			LatestSameMajor string `json:"latest_same_major"`
			Update          string `json:"update"`
		}
	}
	c.get(fmt.Sprintf("/sites/%d", crm), &det)
	got := map[string]string{}
	for _, p := range det.Packages {
		got[p.Name] = p.Update + "|" + p.Latest + "|" + p.LatestSameMajor
	}
	if got["laravel/framework"] != "major|12.3.0|11.46.1" || got["guzzlehttp/guzzle"] != "|7.9.2|7.9.2" ||
		got["phpunit/phpunit"] != "major|11.5.0|10.5.40" || got["psr/log"] != "||" {
		t.Errorf("site packages = %q (transitive psr/log gets no registry data)", got)
	}
}

func TestSiteSBOM(t *testing.T) {
	e := setup(t)
	_, site := seedFleet(e) // shop.example.com: laravel/framework 8.83.27, direct
	e.exec(`INSERT INTO packages (purl, ecosystem, name, version) VALUES
		('pkg:composer/psr/log@1.1.0', 'composer', 'psr/log', '1.1.0'),
		('pkg:npm/%40vitejs/plugin-react@4.3.4', 'npm', '@vitejs/plugin-react', '4.3.4')`)
	e.exec(`INSERT INTO site_packages (site_id, package_id, direct, dev)
		SELECT $1::bigint, id, name LIKE '@vitejs%', name LIKE '@vitejs%' FROM packages WHERE name IN ('psr/log', '@vitejs/plugin-react')`, site)
	c := e.client().login("viewer@example.com")

	req, _ := http.NewRequest("GET", e.srv.URL+fmt.Sprintf("/api/sites/%d/sbom", site), nil)
	resp, err := c.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/vnd.cyclonedx+json; version=1.6" ||
		resp.Header.Get("Content-Disposition") != `attachment; filename="shop.example.com.cdx.json"` {
		t.Fatalf("response: %d %v", resp.StatusCode, resp.Header)
	}
	var bom struct {
		BOMFormat, SpecVersion, SerialNumber string
		Version                              int
		Metadata                             struct {
			Timestamp string
			Tools     struct{ Components []struct{ Type, Name string } }
			Component struct {
				Type, Name string
				BOMRef     string `json:"bom-ref"`
				Properties []struct{ Name, Value string }
			}
		}
		Components []struct {
			Type, Name, Version, PURL, Scope string
			BOMRef                           string `json:"bom-ref"`
			Properties                       []struct{ Name, Value string }
		}
		Dependencies []struct {
			Ref       string
			DependsOn []string `json:"dependsOn"`
		}
	}
	if err := json.NewDecoder(resp.Body).Decode(&bom); err != nil {
		t.Fatal(err)
	}
	uuid := regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.6" || bom.Version != 1 || !uuid.MatchString(bom.SerialNumber) {
		t.Errorf("header = %s %s %d %s", bom.BOMFormat, bom.SpecVersion, bom.Version, bom.SerialNumber)
	}
	if _, err := time.Parse(time.RFC3339, bom.Metadata.Timestamp); err != nil || bom.Metadata.Tools.Components[0].Name != "copan-server" {
		t.Errorf("metadata = %+v", bom.Metadata)
	}
	root := bom.Metadata.Component
	if root.Type != "application" || root.Name != "shop.example.com" || root.BOMRef != fmt.Sprintf("copan-site-%d", site) ||
		!slices.ContainsFunc(root.Properties, func(p struct{ Name, Value string }) bool { return p.Name == "copan:server" && p.Value == "web-01" }) {
		t.Errorf("root = %+v", root)
	}
	got := map[string]string{}
	for _, c := range bom.Components {
		if c.Type != "library" || c.BOMRef != c.PURL {
			t.Errorf("component %+v", c)
		}
		direct := len(c.Properties) == 1 && c.Properties[0] == struct{ Name, Value string }{"copan:direct", "true"}
		got[c.PURL] = fmt.Sprintf("%s %s %s direct=%t", c.Name, c.Version, c.Scope, direct)
	}
	want := map[string]string{
		"pkg:composer/laravel/framework@8.83.27": "laravel/framework 8.83.27 required direct=true",
		"pkg:composer/psr/log@1.1.0":             "psr/log 1.1.0 required direct=false",
		"pkg:npm/%40vitejs/plugin-react@4.3.4":   "@vitejs/plugin-react 4.3.4 optional direct=true",
	}
	if !maps.Equal(got, want) {
		t.Errorf("components:\n got %v\nwant %v", got, want)
	}
	if len(bom.Dependencies) != 1 || bom.Dependencies[0].Ref != root.BOMRef || len(bom.Dependencies[0].DependsOn) != 2 ||
		slices.Contains(bom.Dependencies[0].DependsOn, "pkg:composer/psr/log@1.1.0") {
		t.Errorf("dependencies = %+v (the root depends on the direct ones)", bom.Dependencies)
	}
	if code, _ := c.do("GET", "/sites/99999/sbom", nil); code != 404 {
		t.Errorf("missing site: %d", code)
	}
}

// fixtureVersion is the "version" of a fail2ban JSON fixture.
func fixtureVersion(raw string) string {
	var v struct{ Version string }
	_ = json.Unmarshal([]byte(raw), &v)
	return v.Version
}
