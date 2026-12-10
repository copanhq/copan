// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// Every route of the API, by how it treats a user limited to some sites.
// A new route fails TestEveryRouteIsScoped until it is added here, and a
// scoped one is then covered by TestScopedUserSeesOnlyTheirSites.
var routeClasses = map[string]string{
	"POST /auth/login":    "auth",
	"GET /auth/me":        "auth",
	"POST /auth/logout":   "auth",
	"POST /auth/password": "auth",

	"GET /overview":                 "scoped",
	"GET /servers":                  "scoped",
	"GET /servers/{id}":             "scoped",
	"GET /servers/{id}/metrics":     "scoped",
	"GET /servers/{id}/nginx":       "scoped",
	"GET /servers/{id}/nginx/logs":  "scoped",
	"GET /servers/{id}/nginx/ips":   "scoped",
	"GET /sites":                    "scoped",
	"GET /sites/{id}":               "scoped",
	"GET /sites/{id}/deploys":       "scoped",
	"GET /sites/{id}/vulns/history": "scoped",
	"GET /sites/{id}/sbom":          "scoped",
	"GET /checks/{id}/runs":         "scoped",
	"GET /alerts":                   "scoped",
	"GET /vulns":                    "scoped",
	"GET /eol":                      "scoped",
	"GET /packages":                 "scoped",
	"GET /mutes":                    "scoped",
	"GET /outdated":                 "scoped",

	// The whole server's, not a site's: refused to a user limited to some
	// sites, whatever the role (TestAuthLogsNeedTheWholeFleet).
	"GET /servers/{id}/auth":      "fleet",
	"GET /servers/{id}/auth/logs": "fleet",

	"POST /servers":                 "admin",
	"DELETE /servers/{id}":          "admin",
	"POST /mutes":                   "admin",
	"DELETE /mutes/{id}":            "admin",
	"POST /checks/{id}/dns/accept":  "admin",
	"PATCH /checks/{id}/dns":        "admin",
	"GET /channel-types":            "admin",
	"GET /channels":                 "admin",
	"GET /agent-updates":            "admin",
	"PUT /agent-updates/rollout":    "admin",
	"GET /alert-thresholds":         "admin",
	"PUT /alert-thresholds":         "admin",
	"DELETE /alert-thresholds/{id}": "admin",
	"GET /ssl-reminders":            "admin",
	"PUT /ssl-reminders":            "admin",
	"DELETE /ssl-reminders":         "admin",
	"POST /channels":                "admin",
	"PATCH /channels/{id}":          "admin",
	"POST /channels/{id}/test":      "admin",
	"DELETE /channels/{id}":         "admin",
	"GET /users":                    "admin",
	"POST /users":                   "admin",
	"PATCH /users/{id}":             "admin",
	"DELETE /users/{id}":            "admin",
}

func TestEveryRouteIsScoped(t *testing.T) {
	a := &API{}
	seen := map[string]bool{}
	err := chi.Walk(a.Handler().(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		key := method + " " + route
		seen[key] = true
		if _, ok := routeClasses[key]; !ok {
			t.Errorf("%s is not in routeClasses: decide how a user limited to some sites sees it", key)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for key := range routeClasses {
		if !seen[key] {
			t.Errorf("routeClasses lists %s, which the router no longer has", key)
		}
	}
}

// scopeFixture: client A's site, and client B's on another server with data
// of every kind, all of it marked "secret".
type scopeFixture struct {
	siteA, siteB, serverA, serverB, checkA, checkB int64
}

func seedTwoClients(e *env) scopeFixture {
	ctx := context.Background()
	var f scopeFixture
	one := func(dst *int64, sql string, args ...any) {
		e.t.Helper()
		if err := e.pool.QueryRow(ctx, sql, args...).Scan(dst); err != nil {
			e.t.Fatalf("%s: %v", sql, err)
		}
	}
	one(&f.serverA, `INSERT INTO servers (name, token_hash, last_seen_at) VALUES ('web-a', 'a', now()) RETURNING id`)
	one(&f.serverB, `INSERT INTO servers (name, token_hash, last_seen_at, host) VALUES ('web-secret', 'b', now(),
		'{"os": {"id": "ubuntu", "versionId": "18.04", "prettyName": "Secret Linux 18.04"}}') RETURNING id`)
	one(&f.siteA, `INSERT INTO sites (server_id, key, domains, path, stack, runtime, seen_at)
		VALUES ($1, '/var/www/a', '{shop.acme-client.com}', '/var/www/a', 'laravel', '{"php": "7.4"}', now()) RETURNING id`, f.serverA)
	one(&f.siteB, `INSERT INTO sites (server_id, key, domains, path, stack, runtime, seen_at)
		VALUES ($1, '/var/www/secret', '{shop.secret-client.com}', '/var/www/secret', 'laravel', '{"php": "7.4"}', now()) RETURNING id`, f.serverB)
	e.exec(`INSERT INTO packages (purl, ecosystem, name, version) VALUES
		('pkg:composer/acme/pkg@1.0.0', 'composer', 'acme/pkg', '1.0.0'),
		('pkg:composer/secret/pkg@1.0.0', 'composer', 'secret/pkg', '1.0.0')`)
	e.exec(`INSERT INTO site_packages (site_id, package_id, direct, dev)
		SELECT $1::bigint, id, true, false FROM packages WHERE name = 'acme/pkg'
		UNION ALL SELECT $2::bigint, id, true, false FROM packages WHERE name = 'secret/pkg'`, f.siteA, f.siteB)
	e.exec(`INSERT INTO vulns (id, aliases, summary, severity, fetched_at) VALUES
		('GHSA-a', '{CVE-2099-0001}', 'bug in acme', 'critical', now()),
		('GHSA-s', '{CVE-2099-7777}', 'secret bug', 'critical', now())`)
	e.exec(`INSERT INTO package_vulns (package_id, vuln_id)
		SELECT id, 'GHSA-a' FROM packages WHERE name = 'acme/pkg'
		UNION ALL SELECT id, 'GHSA-s' FROM packages WHERE name = 'secret/pkg'`)
	e.exec(`INSERT INTO eol_cycles (product, cycle, eol_from, is_eol, latest, release_date, fetched_at) VALUES
		('php', '7.4', '2022-11-28', true, '7.4.33', '2019-11-28', now()),
		('ubuntu', '18.04', '2023-05-31', true, '18.04.6', '2018-04-26', now())`)
	one(&f.checkA, `INSERT INTO checks (target, type, status, message, checked_at) VALUES ('shop.acme-client.com', 'uptime', 'ok', '', now()) RETURNING id`)
	one(&f.checkB, `INSERT INTO checks (target, type, status, message, checked_at) VALUES ('shop.secret-client.com', 'uptime', 'fail', 'secret down', now()) RETURNING id`)
	e.exec(`INSERT INTO check_runs (time, check_id, status, latency_ms) VALUES (now(), $1, 'ok', 10), (now(), $2, 'fail', 20)`, f.checkA, f.checkB)
	e.exec(`INSERT INTO metrics (time, server_id, name, tag, value) VALUES (now(), $1, 'cpu.usage_pct', '', 10), (now(), $2, 'cpu.usage_pct', 'secret', 20)`, f.serverA, f.serverB)
	e.exec(`INSERT INTO alerts (rule, subject, severity, title, server_id, opened_at, last_seen_at) VALUES
		('agent_silent', $1, 'critical', 'web-a is silent', $3, now(), now()),
		('site_down', $2, 'warning', 'shop.acme-client.com is down', NULL, now(), now()),
		('agent_silent', $4, 'critical', 'web-secret is silent', $6, now(), now()),
		('disk', $4 || ':disk:/', 'critical', 'web-secret disk', $6, now(), now()),
		('site_down', $5, 'critical', 'shop.secret-client.com is down', NULL, now(), now()),
		('eol', $7, 'warning', 'secret EOL', $6, now(), now()),
		('vuln', 'pkg:secret/pkg@1.0.0', 'critical', 'secret/pkg vulnerable', NULL, now(), now())`,
		fmt.Sprint("server:", f.serverA), fmt.Sprint("check:", f.checkA), f.serverA,
		fmt.Sprint("server:", f.serverB), fmt.Sprint("check:", f.checkB), f.serverB, fmt.Sprint("site:", f.siteB))
	for _, s := range []struct {
		site int64
		pkg  string
	}{{f.siteA, "acme/pkg"}, {f.siteB, "secret/pkg"}} {
		var d int64
		one(&d, `INSERT INTO deploys (site_id, detected_at, old_hash, new_hash) VALUES ($1, now(), 'x', 'y') RETURNING id`, s.site)
		e.exec(`INSERT INTO deploy_changes (deploy_id, package_id, change, direct, dev) SELECT $1, id, 'added', true, false FROM packages WHERE name = $2`, d, s.pkg)
	}
	e.exec(`INSERT INTO site_vulns (site_id, vuln_id, package_id, direct, dev, opened_at)
		SELECT $1::bigint, 'GHSA-a', id, true, false, now() FROM packages WHERE name = 'acme/pkg'
		UNION ALL SELECT $2::bigint, 'GHSA-s', id, true, false, now() FROM packages WHERE name = 'secret/pkg'`, f.siteA, f.siteB)
	e.exec(`INSERT INTO package_latest (ecosystem, name, latest, by_major, checked_at) VALUES
		('composer', 'acme/pkg', '2.0.0', '{"1": "1.4.0", "2": "2.0.0"}', now()),
		('composer', 'secret/pkg', '2.0.0', '{"2": "2.0.0"}', now())`)
	e.exec(`INSERT INTO vuln_mutes (vuln_id, site_id, justification, note) VALUES
		('CVE-2099-0001', $1, 'risk_accepted', 'a note'),
		('CVE-2099-7777', $2, 'risk_accepted', 'secret note'),
		('CVE-2099-0002', NULL, 'risk_accepted', 'fleet-wide secret note')`, f.siteA, f.siteB)
	// Server A also serves another client's vhost: its lines must not reach
	// a user who sees only site A.
	e.exec(`INSERT INTO nginx_logs (time, server_id, id, kind, file, vhost, level, message, line) VALUES
		(now(), $1, 1, 'error', '/var/log/nginx/error.log', 'shop.acme-client.com', 'error', 'upstream timed out', 'upstream timed out'),
		(now(), $1, 2, 'error', '/var/log/nginx/error.log', 'other.secret-client.com', 'error', 'secret upstream', 'secret upstream'),
		(now(), $1, 3, 'error', '/var/log/nginx/error.log', '', 'crit', 'secret global', 'secret global'),
		(now(), $2, 4, 'error', '/var/log/nginx/error.log', 'shop.secret-client.com', 'error', 'secret upstream', 'secret upstream')`, f.serverA, f.serverB)
	// Clients: 192.0.2.10 on A's vhost; 198.51.100.66 only on the other
	// client's vhost of the same server, and on server B.
	e.exec(`INSERT INTO nginx_logs (time, server_id, id, kind, file, vhost, remote_addr, status, line) VALUES
		(now(), $1, 5, 'access', '/var/log/nginx/access.log', 'shop.acme-client.com', '192.0.2.10', 200, 'GET / 200'),
		(now(), $1, 6, 'access', '/var/log/nginx/access.log', 'other.secret-client.com', '198.51.100.66', 418, 'GET / 418'),
		(now(), $2, 7, 'access', '/var/log/nginx/access.log', 'shop.secret-client.com', '198.51.100.66', 418, 'GET / 418')`, f.serverA, f.serverB)
	e.exec(`INSERT INTO nginx_traffic (time, server_id, vhost, requests) VALUES
		(now(), $1, 'shop.acme-client.com', 10), (now(), $1, 'other.secret-client.com', 99), (now(), $2, 'shop.secret-client.com', 5)`, f.serverA, f.serverB)
	return f
}

func TestScopedUserSeesOnlyTheirSites(t *testing.T) {
	e := setup(t)
	f := seedTwoClients(e)
	e.scoped = []int64{f.siteA}
	e.user("scoped@example.com", "viewer")
	c := e.client().login("scoped@example.com")

	// The fixture's B data is real: an unscoped user sees it.
	if code, body := e.client().login("viewer@example.com").do("GET", "/vulns?muted=include", nil); code != 200 || !strings.Contains(string(body), "CVE-2099-7777") {
		t.Fatalf("unscoped /vulns: %d %s", code, body)
	}

	// Each scoped route: A's version answers with A's data and nothing of B;
	// B's ids are not found.
	for _, tc := range []struct {
		route, path, want string // want: a string that must be in A's answer
		b                 string // the path with B's id, if the route takes one
	}{
		{"GET /overview", "/overview", "web-a", ""},
		{"GET /servers", "/servers", "web-a", ""},
		{"GET /servers/{id}", fmt.Sprint("/servers/", f.serverA), "shop.acme-client.com", fmt.Sprint("/servers/", f.serverB)},
		{"GET /servers/{id}/metrics", fmt.Sprint("/servers/", f.serverA, "/metrics?names=cpu.usage_pct&range=1h"), "cpu.usage_pct", fmt.Sprint("/servers/", f.serverB, "/metrics?names=cpu.usage_pct&range=1h")},
		{"GET /sites", "/sites", "shop.acme-client.com", ""},
		{"GET /sites/{id}", fmt.Sprint("/sites/", f.siteA), "acme/pkg", fmt.Sprint("/sites/", f.siteB)}, // its CVE is muted
		{"GET /sites/{id}/deploys", fmt.Sprint("/sites/", f.siteA, "/deploys"), "acme/pkg", fmt.Sprint("/sites/", f.siteB, "/deploys")},
		{"GET /sites/{id}/vulns/history", fmt.Sprint("/sites/", f.siteA, "/vulns/history"), "CVE-2099-0001", fmt.Sprint("/sites/", f.siteB, "/vulns/history")},
		{"GET /checks/{id}/runs", fmt.Sprint("/checks/", f.checkA, "/runs?range=1h"), "points", fmt.Sprint("/checks/", f.checkB, "/runs?range=1h")},
		{"GET /alerts", "/alerts", "web-a is silent", ""},
		{"GET /vulns", "/vulns?severity=unknown&all=1&muted=include", "CVE-2099-0001", ""},
		{"GET /eol", "/eol", "shop.acme-client.com", ""},
		{"GET /packages", "/packages?q=pkg", "acme/pkg", ""},
		{"GET /packages", "/packages?name=secret/pkg", "", ""},
		{"GET /mutes", "/mutes?all=1", "a note", ""},
		{"GET /outdated", "/outdated", "acme/pkg", ""},
		{"GET /sites/{id}/sbom", fmt.Sprint("/sites/", f.siteA, "/sbom"), "pkg:composer/acme/pkg@1.0.0", fmt.Sprint("/sites/", f.siteB, "/sbom")},
		{"GET /servers/{id}/nginx", fmt.Sprint("/servers/", f.serverA, "/nginx?range=1h"), "upstream timed out", fmt.Sprint("/servers/", f.serverB, "/nginx?range=1h")},
		{"GET /servers/{id}/nginx/logs", fmt.Sprint("/servers/", f.serverA, "/nginx/logs?range=1h"), "upstream timed out", fmt.Sprint("/servers/", f.serverB, "/nginx/logs?range=1h")},
		{"GET /servers/{id}/nginx/logs", fmt.Sprint("/servers/", f.serverA, "/nginx/logs?range=1h&q=host:*"), "upstream timed out", ""},
		{"GET /servers/{id}/nginx/ips", fmt.Sprint("/servers/", f.serverA, "/nginx/ips?range=1h"), "192.0.2.10", fmt.Sprint("/servers/", f.serverB, "/nginx/ips?range=1h")},
		{"GET /servers/{id}/nginx/ips", fmt.Sprint("/servers/", f.serverA, "/nginx/ips?range=1h&vhost=other.secret-client.com"), "", ""},
	} {
		if routeClasses[tc.route] != "scoped" {
			t.Errorf("%s: not a scoped route", tc.route)
		}
		code, body := c.do("GET", tc.path, nil)
		if code != 200 {
			t.Errorf("GET %s: %d %s", tc.path, code, body)
			continue
		}
		if b := strings.ToLower(string(body)); strings.Contains(b, "secret") || strings.Contains(b, "198.51.100.66") || strings.Contains(b, `"status":418`) {
			t.Errorf("GET %s leaks client B: %s", tc.path, body)
		}
		if !strings.Contains(string(body), tc.want) {
			t.Errorf("GET %s: no %q in %s", tc.path, tc.want, body)
		}
		if tc.b != "" {
			if code, body := c.do("GET", tc.b, nil); code != 404 {
				t.Errorf("GET %s (client B): %d %s, want 404", tc.b, code, body)
			}
		}
	}
	// Every scoped route is in the table above.
	for route, class := range routeClasses {
		if class == "scoped" && !slices.ContainsFunc([]string{
			"GET /overview", "GET /servers", "GET /servers/{id}", "GET /servers/{id}/metrics", "GET /sites", "GET /sites/{id}",
			"GET /sites/{id}/deploys", "GET /sites/{id}/vulns/history", "GET /checks/{id}/runs", "GET /alerts", "GET /vulns",
			"GET /eol", "GET /packages", "GET /mutes", "GET /outdated", "GET /sites/{id}/sbom", "GET /servers/{id}/nginx", "GET /servers/{id}/nginx/logs",
			"GET /servers/{id}/nginx/ips",
		}, func(r string) bool { return r == route }) {
			t.Errorf("%s is scoped but not tested here", route)
		}
	}

	// Counts follow the scope too, not only lists.
	var o struct {
		Servers struct{ Total int }
		Sites   int
		Alerts  map[string]int
		Vulns   struct{ Critical int }
		EOL     struct{ Ended int }
		Uptime  struct{ Up, Down, Total int }
	}
	c.get("/overview", &o)
	if o.Servers.Total != 1 || o.Sites != 1 || o.Alerts["critical"] != 1 || o.Alerts["warning"] != 1 ||
		o.Vulns.Critical != 0 || o.EOL.Ended != 1 || o.Uptime.Total != 1 || o.Uptime.Down != 0 {
		t.Errorf("scoped overview = %+v (A's critical CVE is muted, its PHP 7.4 is EOL)", o)
	}
	var servers []serverSummary
	c.get("/servers", &servers)
	if len(servers) != 1 || servers[0].Sites != 1 || servers[0].Critical != 1 {
		t.Errorf("scoped servers = %+v", servers)
	}
}

// Admin routes act on the fleet: refused to an admin limited to some sites.
func TestScopedAdminCannotUseAdminRoutes(t *testing.T) {
	e := setup(t)
	f := seedTwoClients(e)
	e.scoped = []int64{f.siteA}
	e.user("scoped-admin@example.com", "admin")
	c := e.client().login("scoped-admin@example.com")
	for _, req := range [][2]string{
		{"GET", "/users"}, {"GET", "/channels"}, {"POST", "/servers"},
		{"DELETE", fmt.Sprint("/servers/", f.serverB)}, {"POST", fmt.Sprint("/checks/", f.checkB, "/dns/accept")},
	} {
		if code, body := c.do(req[0], req[1], map[string]any{}); code != 403 {
			t.Errorf("%s %s: %d %s, want 403", req[0], req[1], code, body)
		}
	}
	if n := e.count(`SELECT count(*) FROM servers`); n != 2 {
		t.Errorf("servers = %d, a scoped admin deleted one", n)
	}
	// An unscoped admin still can.
	if code, _ := e.client().login("admin@example.com").do("GET", "/users", nil); code != 200 {
		t.Errorf("unscoped admin GET /users: %d", code)
	}
}
