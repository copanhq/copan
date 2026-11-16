// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package ingest

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/gen/copan/agent/v1/agentv1connect"
	"github.com/copanhq/copan/internal/agent/discover"
	"github.com/copanhq/copan/internal/agent/sender"
	"github.com/copanhq/copan/internal/agent/wire"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/db/dbtest"
)

var (
	// t0 is when test envelopes were collected; serverNow is the server's
	// clock, later than all of them, so none is clamped as a future timestamp.
	t0        = time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	serverNow = t0.Add(24 * time.Hour)
)

type harness struct {
	t    *testing.T
	pool *pgxpool.Pool
	q    *db.Queries
	svc  *Service
	url  string
	now  time.Time
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	pool := dbtest.New(t)
	h := &harness{t: t, pool: pool, q: db.New(pool), now: serverNow}
	h.svc = New(pool, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.svc.now = func() time.Time { return h.now }

	cs := connect.NewServer(Auth(h.q))
	agentv1connect.RegisterAgentServiceHandler(cs, h.svc)
	mux := http.NewServeMux()
	connecthttp.Mount(mux, cs)
	hs := httptest.NewServer(mux)
	t.Cleanup(hs.Close)
	h.url = hs.URL
	return h
}

// agent returns a real agent client (internal/agent/sender) for a token file
// holding tok, so these tests exercise exactly what agents send.
func (h *harness) agent(tok string) (*sender.Client, string) {
	h.t.Helper()
	p := filepath.Join(h.t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(tok+"\n"), 0o600); err != nil {
		h.t.Fatal(err)
	}
	c, err := sender.NewClient(sender.ClientOptions{ServerURL: h.url, TokenFile: p, Version: "9.9.9"})
	if err != nil {
		h.t.Fatal(err)
	}
	return c, p
}

// enrolled creates a server, runs Register through the agent client and
// returns a client holding the server token.
func (h *harness) enrolled(name string) (*sender.Client, int64) {
	h.t.Helper()
	tok, id, err := Enroll(context.Background(), h.pool, name, time.Hour)
	if err != nil {
		h.t.Fatal(err)
	}
	h.now = time.Now() // enrollment expiry is checked against the service clock
	c, _ := h.agent(tok)
	if done, err := c.EnsureRegistered(context.Background(), "machine-"+name, name); err != nil || !done {
		h.t.Fatalf("register: done=%v err=%v", done, err)
	}
	h.now = serverNow
	return c, id
}

func newID(at time.Time) string { return ulid.MustNew(ulid.Timestamp(at), rand.Reader).String() }

func metricsEnv(at time.Time, vals ...float64) *agentv1.Envelope {
	var ms []*agentv1.Metric
	for i, v := range vals {
		ms = append(ms, &agentv1.Metric{Name: "cpu.usage_pct", Tag: string(rune('a' + i)), Value: v})
	}
	return &agentv1.Envelope{Id: newID(at), CollectedAt: timestamppb.New(at), Payload: &agentv1.Envelope_Metrics{Metrics: &agentv1.MetricsSample{Metrics: ms}}}
}

func hostEnv(at time.Time, kernel string) *agentv1.Envelope {
	return &agentv1.Envelope{Id: newID(at), CollectedAt: timestamppb.New(at), Payload: &agentv1.Envelope_Host{Host: &agentv1.Host{Hostname: "web-01", Kernel: kernel}}}
}

func invEnv(at time.Time, sites ...*agentv1.Site) *agentv1.Envelope {
	return &agentv1.Envelope{Id: newID(at), CollectedAt: timestamppb.New(at), Payload: &agentv1.Envelope_Inventory{Inventory: &agentv1.Inventory{Sites: sites, Warnings: []string{"nginx: x"}}}}
}

func shop(lock string, pkgs ...string) *agentv1.Site {
	s := &agentv1.Site{
		Domains: []string{"shop.example.com"}, Path: "/var/www/shop", Stack: agentv1.Stack_STACK_LARAVEL,
		Runtime: map[string]string{"php": "8.2"}, FrameworkVersion: "11.31.0", LockHash: lock,
		Backends: []*agentv1.Backend{{Kind: agentv1.BackendKind_BACKEND_KIND_FASTCGI, Addr: "unix:/run/php/php8.2-fpm.sock"}},
		Source:   agentv1.Source_SOURCE_NGINX,
	}
	for _, p := range pkgs {
		s.Packages = append(s.Packages, &agentv1.Package{Ecosystem: agentv1.Ecosystem_ECOSYSTEM_COMPOSER, Name: p, Version: "1.0.0", Purl: "pkg:composer/" + p + "@1.0.0", Direct: true})
	}
	return s
}

func (h *harness) report(c *sender.Client, envs ...*agentv1.Envelope) *agentv1.ReportResponse {
	h.t.Helper()
	resp, err := c.Report(context.Background(), &agentv1.ReportRequest{AgentVersion: "9.9.9", MachineId: "m", Envelopes: envs})
	if err != nil {
		h.t.Fatalf("report: %v", err)
	}
	return resp
}

func (h *harness) exec(sql string, args ...any) {
	h.t.Helper()
	if _, err := h.pool.Exec(context.Background(), sql, args...); err != nil {
		h.t.Fatalf("%s: %v", sql, err)
	}
}

func (h *harness) count(sql string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		h.t.Fatalf("%s: %v", sql, err)
	}
	return n
}

func TestEnrollment(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tok, id, err := Enroll(ctx, h.pool, "web-01", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h.now = time.Now()

	c, file := h.agent(tok)
	if done, err := c.EnsureRegistered(ctx, "m-1", "web-01"); err != nil || !done {
		t.Fatalf("register: %v %v", done, err)
	}
	saved, _ := os.ReadFile(file)
	srv, err := h.q.GetServer(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(srv.TokenHash, HashToken(string(saved[:len(saved)-1]))) || srv.MachineID != "m-1" || srv.Hostname != "web-01" {
		t.Errorf("server after register: %+v", srv)
	}

	// The same enrollment token a second time: rejected.
	c2, _ := h.agent(tok)
	if _, err := c2.EnsureRegistered(ctx, "m-2", "intruder"); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("reused enrollment token: err = %v", err)
	}

	// Expired.
	old, _, _ := Enroll(ctx, h.pool, "web-02", time.Minute)
	h.now = time.Now().Add(2 * time.Minute)
	c3, _ := h.agent(old)
	if _, err := c3.EnsureRegistered(ctx, "m-3", "web-02"); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("expired enrollment token: err = %v", err)
	}
}

func TestReportAuth(t *testing.T) {
	h := newHarness(t)
	c, _ := h.agent("copan_not-a-real-token")
	_, err := c.Report(context.Background(), &agentv1.ReportRequest{Envelopes: []*agentv1.Envelope{metricsEnv(t0, 1)}})
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("unknown token: err = %v", err)
	}
	if n := h.count("SELECT count(*) FROM metrics"); n != 0 {
		t.Errorf("stored %d metrics without auth", n)
	}
}

func TestMetricsIdempotent(t *testing.T) {
	h := newHarness(t)
	c, id := h.enrolled("web-01")
	e := metricsEnv(t0, 12.5, 40)

	r1 := h.report(c, e)
	r2 := h.report(c, e) // the agent retries: same envelope again
	if !slices.Equal(r1.GetAcceptedIds(), []string{e.Id}) || !slices.Equal(r2.GetAcceptedIds(), []string{e.Id}) {
		t.Errorf("accepted %v / %v", r1.GetAcceptedIds(), r2.GetAcceptedIds())
	}
	if n := h.count("SELECT count(*) FROM metrics WHERE server_id = $1", id); n != 2 {
		t.Errorf("metric rows = %d, want 2 (the retry must not duplicate)", n)
	}
	if !r1.GetServerTime().AsTime().Equal(serverNow) {
		t.Errorf("server_time = %v", r1.GetServerTime().AsTime())
	}
	srv, _ := h.q.GetServer(context.Background(), id)
	if srv.AgentVersion != "9.9.9" || srv.LastSeenAt == nil || !srv.LastSeenAt.Equal(serverNow) {
		t.Errorf("touch: version=%q last_seen=%v", srv.AgentVersion, srv.LastSeenAt)
	}

	// Non-finite values are dropped, not stored.
	h.report(c, &agentv1.Envelope{Id: newID(t0), CollectedAt: timestamppb.New(t0), Payload: &agentv1.Envelope_Metrics{
		Metrics: &agentv1.MetricsSample{Metrics: []*agentv1.Metric{{Name: "x", Value: nan()}}},
	}})
	if n := h.count("SELECT count(*) FROM metrics WHERE name = 'x'"); n != 0 {
		t.Errorf("NaN stored")
	}
}

func nan() float64 { var z float64; return z / z }

func TestHostLastWriteWins(t *testing.T) {
	h := newHarness(t)
	c, id := h.enrolled("web-01")
	newer, older := hostEnv(t0.Add(time.Hour), "6.8.0"), hostEnv(t0, "5.15.0")
	h.report(c, newer)
	h.report(c, older) // late, from the agent's queue
	srv, _ := h.q.GetServer(context.Background(), id)
	var host agentv1.Host
	if err := protojson.Unmarshal(srv.Host, &host); err != nil {
		t.Fatal(err)
	}
	if host.GetKernel() != "6.8.0" || !srv.HostAt.Equal(t0.Add(time.Hour)) {
		t.Errorf("host kernel=%q at=%v; the older snapshot must not win", host.GetKernel(), srv.HostAt)
	}
}

func TestInventoryLifecycle(t *testing.T) {
	h := newHarness(t)
	c, id := h.enrolled("web-01")
	ctx := context.Background()
	blog := &agentv1.Site{Domains: []string{"blog.example.com"}, Stack: agentv1.Stack_STACK_UNKNOWN,
		Backends: []*agentv1.Backend{{Kind: agentv1.BackendKind_BACKEND_KIND_FASTCGI, Addr: "unix:/run/php/php8.3-fpm.sock"}}}

	h.report(c, invEnv(t0, shop("sha256:a", "laravel/framework", "guzzlehttp/guzzle"), blog))
	sites, _ := h.q.ListSites(ctx, id)
	if len(sites) != 2 {
		t.Fatalf("sites = %d", len(sites))
	}
	var shopID int64
	for _, s := range sites {
		if s.Key == "/var/www/shop" {
			shopID = s.ID
			var rt map[string]string
			json.Unmarshal(s.Runtime, &rt) // jsonb comes back normalized, compare decoded
			if s.Stack != "laravel" || s.FrameworkVersion != "11.31.0" || rt["php"] != "8.2" {
				t.Errorf("shop row: %+v", s)
			}
		} else if s.Key != "nopath:blog.example.com|unix:/run/php/php8.3-fpm.sock" || s.Stack != "unknown" {
			t.Errorf("path-less site key/stack: %q %q", s.Key, s.Stack)
		}
	}
	pkgs, _ := h.q.ListSitePackages(ctx, shopID)
	if len(pkgs) != 2 || pkgs[0].Ecosystem != "composer" || !pkgs[0].Direct {
		t.Errorf("packages: %+v", pkgs)
	}
	srv, _ := h.q.GetServer(ctx, id)
	if !slices.Equal(srv.InventoryWarnings, []string{"nginx: x"}) {
		t.Errorf("inventory warnings = %q", srv.InventoryWarnings)
	}

	// Deploy: lock hash changes, a package is replaced. Blog disappears.
	h.report(c, invEnv(t0.Add(time.Hour), shop("sha256:b", "laravel/framework", "monolog/monolog")))
	pkgs, _ = h.q.ListSitePackages(ctx, shopID)
	if len(pkgs) != 2 || pkgs[1].Name != "monolog/monolog" {
		t.Errorf("packages after deploy: %+v", pkgs)
	}
	deploys, _ := h.q.ListDeploys(ctx, shopID)
	if len(deploys) != 1 || deploys[0].OldHash != "sha256:a" || deploys[0].NewHash != "sha256:b" {
		t.Errorf("deploys = %+v", deploys)
	}
	if n := h.count("SELECT count(*) FROM sites WHERE server_id = $1 AND gone_at IS NOT NULL", id); n != 1 {
		t.Errorf("gone sites = %d, want blog", n)
	}

	// A stale inventory (older than what's stored) changes nothing.
	h.report(c, invEnv(t0.Add(30*time.Minute), shop("sha256:a", "laravel/framework"), blog))
	if d, _ := h.q.ListDeploys(ctx, shopID); len(d) != 1 {
		t.Errorf("stale inventory created a deploy: %+v", d)
	}
	if n := h.count("SELECT count(*) FROM sites WHERE gone_at IS NOT NULL"); n != 1 {
		t.Error("stale inventory resurrected blog")
	}

	// Same lock hash: no deploy, packages untouched. Blog comes back.
	h.report(c, invEnv(t0.Add(2*time.Hour), shop("sha256:b", "laravel/framework", "monolog/monolog"), blog))
	if d, _ := h.q.ListDeploys(ctx, shopID); len(d) != 1 {
		t.Errorf("unchanged lock hash created a deploy")
	}
	if n := h.count("SELECT count(*) FROM sites WHERE gone_at IS NOT NULL"); n != 0 {
		t.Error("blog still marked gone after reappearing")
	}
	// Packages are shared rows across sites/servers: one row per PURL.
	if n := h.count("SELECT count(*) FROM packages"); n != 3 {
		t.Errorf("package rows = %d, want 3 distinct PURLs", n)
	}
}

func composer(name, version string, direct, dev bool) *agentv1.Package {
	return &agentv1.Package{Ecosystem: agentv1.Ecosystem_ECOSYSTEM_COMPOSER, Name: name, Version: version,
		Purl: "pkg:composer/" + name + "@" + version, Direct: direct, Dev: dev}
}

func siteWith(lock string, pkgs ...*agentv1.Package) *agentv1.Site {
	s := shop(lock)
	s.Packages = pkgs
	return s
}

// changes renders a deploy's rows as "added composer/name@version direct dev".
func (h *harness) changes(deployID int64) []string {
	h.t.Helper()
	rows, err := h.q.ListDeployChanges(context.Background(), deployID)
	if err != nil {
		h.t.Fatal(err)
	}
	out := []string{}
	for _, r := range rows {
		out = append(out, fmt.Sprintf("%s %s/%s@%s %t %t", r.Change, r.Ecosystem, r.Name, r.Version, r.Direct, r.Dev))
	}
	return out
}

func TestDeployChanges(t *testing.T) {
	h := newHarness(t)
	c, id := h.enrolled("web-01")
	ctx := context.Background()

	h.report(c, invEnv(t0, siteWith("sha256:a",
		composer("laravel/framework", "11.0.0", true, false),
		composer("guzzlehttp/guzzle", "7.8.0", false, false),
		composer("phpunit/phpunit", "10.5.0", true, true),
		composer("monolog/monolog", "3.5.0", false, false),
	)))
	sites, _ := h.q.ListSites(ctx, id)
	siteID := sites[0].ID
	if n := h.count("SELECT count(*) FROM deploy_changes"); n != 0 {
		t.Fatalf("first inventory recorded %d changes", n)
	}

	// Bump, removal, addition, and a flags-only change (phpunit) that is not one.
	deploy := invEnv(t0.Add(time.Hour), siteWith("sha256:b",
		composer("laravel/framework", "11.1.0", true, false),
		composer("phpunit/phpunit", "10.5.0", false, true),
		composer("monolog/monolog", "3.5.0", false, false),
		composer("symfony/console", "7.1.0", false, false),
	))
	h.report(c, deploy)
	// The agent retries (already ingested), and a stale inventory arrives late.
	h.report(c, deploy)
	h.report(c, invEnv(t0.Add(30*time.Minute), siteWith("sha256:a")))

	deploys, _ := h.q.ListDeploys(ctx, siteID)
	if len(deploys) != 1 {
		t.Fatalf("deploys = %+v", deploys)
	}
	want := []string{
		"removed composer/guzzlehttp/guzzle@7.8.0 false false",
		"removed composer/laravel/framework@11.0.0 true false",
		"added composer/laravel/framework@11.1.0 true false",
		"added composer/symfony/console@7.1.0 false false",
	}
	if got := h.changes(deploys[0].ID); !slices.Equal(got, want) {
		t.Errorf("changes:\n got %q\nwant %q", got, want)
	}

	// Every package gone (the lock file now lists nothing): all removed,
	// with the flags they had on the site.
	h.report(c, invEnv(t0.Add(2*time.Hour), siteWith("sha256:c")))
	deploys, _ = h.q.ListDeploys(ctx, siteID)
	if len(deploys) != 2 {
		t.Fatalf("deploys = %+v", deploys)
	}
	want = []string{
		"removed composer/laravel/framework@11.1.0 true false",
		"removed composer/monolog/monolog@3.5.0 false false",
		"removed composer/phpunit/phpunit@10.5.0 false true",
		"removed composer/symfony/console@7.1.0 false false",
	}
	if got := h.changes(deploys[1].ID); !slices.Equal(got, want) {
		t.Errorf("changes after emptying:\n got %q\nwant %q", got, want)
	}

	// The lock hash vanishes and comes back: not deploys, so nothing recorded.
	h.report(c, invEnv(t0.Add(3*time.Hour), siteWith("")))
	h.report(c, invEnv(t0.Add(4*time.Hour), siteWith("sha256:d", composer("laravel/framework", "11.2.0", true, false))))
	if d, _ := h.q.ListDeploys(ctx, siteID); len(d) != 2 {
		t.Errorf("deploys after the hash vanished = %d, want 2", len(d))
	}
	if n := h.count("SELECT count(*) FROM deploy_changes"); n != 8 {
		t.Errorf("deploy_changes rows = %d, want 8", n)
	}

	// Deleting the server cascades through sites and deploys.
	if _, err := h.pool.Exec(ctx, "DELETE FROM servers WHERE id = $1", id); err != nil {
		t.Fatal(err)
	}
	if n := h.count("SELECT count(*) FROM deploy_changes"); n != 0 {
		t.Errorf("deploy_changes rows after server delete = %d", n)
	}
}

// timeline renders a site's site_vulns rows as
// "VULN name@version open|reason +Nh[ dev]", times as hours after t0.
func (h *harness) timeline(siteID int64) []string {
	h.t.Helper()
	rows, err := h.q.ListSiteVulnRows(context.Background(), siteID)
	if err != nil {
		h.t.Fatal(err)
	}
	hours := func(at time.Time) string { return fmt.Sprintf("+%gh", at.Sub(t0).Hours()) }
	out := []string{}
	for _, r := range rows {
		s := fmt.Sprintf("%s %s@%s %s", r.VulnID, r.Name, r.Version, hours(r.OpenedAt))
		if r.ClosedAt != nil {
			s += fmt.Sprintf("-%s %s", hours(*r.ClosedAt), r.CloseReason.String)
		} else {
			s += " open"
		}
		if r.Dev {
			s += " dev"
		}
		out = append(out, s)
	}
	return out
}

func TestVulnTimeline(t *testing.T) {
	h := newHarness(t)
	c, id := h.enrolled("web-01")
	ctx := context.Background()
	at := func(hours int) time.Time { return t0.Add(time.Duration(hours) * time.Hour) }
	api := func(pkgs ...*agentv1.Package) *agentv1.Site {
		s := siteWith("sha256:x", pkgs...)
		s.Path, s.Domains = "/var/www/api", []string{"api.example.com"}
		return s
	}
	laravel11 := composer("laravel/framework", "11.0.0", true, false)
	laravel111 := composer("laravel/framework", "11.1.0", true, false)
	guzzle := composer("guzzlehttp/guzzle", "7.8.0", false, false)
	phpunit := composer("phpunit/phpunit", "10.5.0", true, true)

	h.report(c, invEnv(at(0), siteWith("sha256:a", laravel11, guzzle, phpunit), api(laravel11)))
	sites, _ := h.q.ListSites(ctx, id)
	shopID, apiID := sites[1].ID, sites[0].ID // ordered by key
	if n := h.count("SELECT count(*) FROM site_vulns"); n != 0 {
		t.Fatalf("site_vulns before any advisory: %d", n)
	}

	// The OSV sync finds advisories. The next inventory, though nothing in
	// it changed, opens them.
	h.exec(`INSERT INTO packages (purl, ecosystem, name, version)
		VALUES ('pkg:composer/laravel/framework@11.1.0', 'composer', 'laravel/framework', '11.1.0')`)
	h.exec(`INSERT INTO vulns (id, severity, fetched_at) VALUES ('V1', 'critical', now()), ('V2', 'high', now()), ('V3', 'high', now()), ('V4', 'low', now())`)
	h.exec(`INSERT INTO package_vulns (package_id, vuln_id)
		SELECT p.id, v.vuln FROM packages p JOIN (VALUES
			('laravel/framework', '11.0.0', 'V1'), ('laravel/framework', '11.1.0', 'V1'),
			('laravel/framework', '11.0.0', 'V2'), ('guzzlehttp/guzzle', '7.8.0', 'V3'),
			('phpunit/phpunit', '10.5.0', 'V4')) AS v(name, version, vuln)
		ON p.name = v.name AND p.version = v.version`)
	h.report(c, invEnv(at(1), siteWith("sha256:a", laravel11, guzzle, phpunit), api(laravel11)))

	// Deploy: laravel bumped to a version still affected by V1, guzzle
	// removed. Then a retry and a late, stale inventory: no effect.
	deploy := invEnv(at(2), siteWith("sha256:b", laravel111, phpunit), api(laravel11))
	h.report(c, deploy)
	h.report(c, deploy)
	h.report(c, invEnv(at(1).Add(30*time.Minute), siteWith("sha256:a", laravel11, guzzle, phpunit), api(laravel11)))

	// V4 is withdrawn; the api site leaves the inventory, then comes back.
	h.exec(`UPDATE vulns SET withdrawn_at = now() WHERE id = 'V4'`)
	h.report(c, invEnv(at(3), siteWith("sha256:b", laravel111, phpunit)))
	h.report(c, invEnv(at(4), siteWith("sha256:b", laravel111, phpunit), api(laravel11)))

	want := []string{
		"V1 laravel/framework@11.0.0 +1h-+2h upgraded",
		"V2 laravel/framework@11.0.0 +1h-+2h upgraded",
		"V3 guzzlehttp/guzzle@7.8.0 +1h-+2h removed",
		"V4 phpunit/phpunit@10.5.0 +1h-+3h withdrawn dev",
		"V1 laravel/framework@11.1.0 +2h open",
	}
	if got := h.timeline(shopID); !slices.Equal(got, want) {
		t.Errorf("shop timeline:\n got %q\nwant %q", got, want)
	}
	want = []string{
		"V1 laravel/framework@11.0.0 +1h-+3h site_gone",
		"V2 laravel/framework@11.0.0 +1h-+3h site_gone",
		"V1 laravel/framework@11.0.0 +4h open",
		"V2 laravel/framework@11.0.0 +4h open",
	}
	if got := h.timeline(apiID); !slices.Equal(got, want) {
		t.Errorf("api timeline:\n got %q\nwant %q", got, want)
	}

	// An inventory stamped before a row was opened (the agent's clock is
	// behind the server's) closes it at its opening time, not before.
	h.exec(`UPDATE site_vulns SET opened_at = $1 WHERE site_id = $2 AND closed_at IS NULL`, at(10), apiID)
	h.report(c, invEnv(at(5), siteWith("sha256:b", laravel111, phpunit)))
	if n := h.count(`SELECT count(*) FROM site_vulns WHERE site_id = $1 AND closed_at = $2 AND close_reason = 'site_gone'`, apiID, at(10)); n != 2 {
		t.Errorf("rows closed at their opening time = %d, want 2", n)
	}
}

func TestValidation(t *testing.T) {
	h := newHarness(t)
	c, id := h.enrolled("web-01")

	_, err := c.Report(context.Background(), &agentv1.ReportRequest{Envelopes: []*agentv1.Envelope{{Id: "", CollectedAt: timestamppb.New(t0)}}})
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("empty id: err = %v", err)
	}

	// A clock far ahead is clamped, not rejected (rejecting = the agent drops data).
	future := metricsEnv(serverNow.Add(48*time.Hour), 1)
	// An envelope without a payload (e.g. a type this server doesn't know) is acknowledged.
	unknown := &agentv1.Envelope{Id: newID(t0), CollectedAt: timestamppb.New(t0)}
	resp := h.report(c, future, unknown)
	if len(resp.GetAcceptedIds()) != 2 {
		t.Errorf("accepted %v", resp.GetAcceptedIds())
	}
	var at time.Time
	h.pool.QueryRow(context.Background(), "SELECT time FROM metrics WHERE server_id = $1", id).Scan(&at)
	if !at.Equal(serverNow) {
		t.Errorf("future timestamp stored as %v, want clamped to %v", at, serverNow)
	}
}

// TestFixtureInventories ingests what the real agent produces for every
// fixture host (discover → wire), one server per host, so the schema keeps up
// with the agent.
func TestFixtureInventories(t *testing.T) {
	h := newHarness(t)
	confs, _ := filepath.Glob("../../agent/testdata/web-*/etc/nginx/nginx.conf")
	if len(confs) == 0 {
		t.Fatal("no fixtures")
	}
	purls := map[string]bool{}
	for _, cf := range confs {
		dir := filepath.Clean(filepath.Join(cf, "../../.."))
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		res, err := discover.Discover(root.FS(), discover.Options{Packages: true})
		root.Close()
		if err != nil {
			t.Fatal(err)
		}
		c, id := h.enrolled(filepath.Base(dir))
		inv := wire.Inventory(res)
		var links int
		for _, s := range inv.GetSites() {
			links += len(s.GetPackages())
			for _, p := range s.GetPackages() {
				purls[p.GetPurl()] = true
			}
		}
		h.report(c, &agentv1.Envelope{Id: newID(t0), CollectedAt: timestamppb.New(t0), Payload: &agentv1.Envelope_Inventory{Inventory: inv}})

		if n := h.count("SELECT count(*) FROM sites WHERE server_id = $1", id); n != len(inv.GetSites()) {
			t.Errorf("%s: sites = %d, want %d", filepath.Base(dir), n, len(inv.GetSites()))
		}
		n := h.count("SELECT count(*) FROM site_packages sp JOIN sites s ON s.id = sp.site_id WHERE s.server_id = $1", id)
		if n != links {
			t.Errorf("%s: site_packages = %d, want %d", filepath.Base(dir), n, links)
		}
	}
	if n := h.count("SELECT count(*) FROM packages"); n != len(purls) {
		t.Errorf("packages = %d, want %d distinct PURLs across the fleet", n, len(purls))
	}
	if n := h.count(`SELECT count(*) FROM sites WHERE detail ? 'backends'`); n == 0 {
		t.Error("site detail lost backends")
	}
}

func healthEnv(at time.Time, sites ...*agentv1.AppHealth) *agentv1.Envelope {
	return &agentv1.Envelope{Id: newID(at), CollectedAt: timestamppb.New(at), Payload: &agentv1.Envelope_AppHealth{AppHealth: &agentv1.AppHealthSample{Sites: sites}}}
}

func TestAppHealth(t *testing.T) {
	h := newHarness(t)
	c, id := h.enrolled("web-01")
	ctx := context.Background()
	// shop (with a path); two path-less sites behind one domain; next.example.com path-less.
	proxied := func(domain, backend string) *agentv1.Site {
		return &agentv1.Site{Domains: []string{domain}, Stack: agentv1.Stack_STACK_NEXTJS,
			Backends: []*agentv1.Backend{{Kind: agentv1.BackendKind_BACKEND_KIND_PROXY, Addr: backend}}}
	}
	h.report(c, invEnv(t0, shop("sha256:a"), proxied("next.example.com", "127.0.0.1:3000"),
		proxied("shared.example.com", "127.0.0.1:3001"), proxied("shared.example.com", "127.0.0.1:3002")))
	sites, _ := h.q.ListSites(ctx, id)
	key := map[string]int64{}
	for _, s := range sites {
		key[s.Key] = s.ID
	}
	shopID, nextID := key["/var/www/shop"], key["nopath:next.example.com|127.0.0.1:3000"]

	jobs := int64(3)
	ok := func(path, domain string) *agentv1.AppHealth {
		return &agentv1.AppHealth{Path: path, Domain: domain, Url: "http://127.0.0.1/h", Status: agentv1.HealthStatus_HEALTH_STATUS_OK,
			HttpStatus: 200, LatencyMs: 12, FailedJobs: &jobs, Environment: "production",
			Checks: []*agentv1.HealthCheck{{Name: "database", Status: agentv1.HealthStatus_HEALTH_STATUS_OK, DurationMs: 3}}}
	}
	failing := &agentv1.AppHealth{Path: "/var/www/shop", Domain: "shop.example.com", Url: "http://127.0.0.1/h",
		Status: agentv1.HealthStatus_HEALTH_STATUS_FAIL, HttpStatus: 503,
		Checks: []*agentv1.HealthCheck{{Name: "database", Status: agentv1.HealthStatus_HEALTH_STATUS_FAIL, Message: strings.Repeat("x", 2000)}}}

	first := healthEnv(t0.Add(time.Minute),
		ok("/var/www/shop", "shop.example.com"), // by path
		ok("", "next.example.com"),              // path-less: by domain
		ok("", "shared.example.com"),            // two sites: dropped
		ok("/var/www/gone", "nowhere.example.com"))
	h.report(c, first)
	h.report(c, first) // retry: nothing twice
	h.report(c, healthEnv(t0.Add(2*time.Minute), failing))
	h.report(c, healthEnv(t0.Add(3*time.Minute), failing))
	h.report(c, healthEnv(t0.Add(90*time.Second), ok("/var/www/shop", ""))) // late, from the agent's queue

	if n := h.count("SELECT count(*) FROM app_health"); n != 2 {
		t.Errorf("app_health rows = %d, want shop and next", n)
	}
	got, err := h.q.GetAppHealth(ctx, shopID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "fail" || got.Streak != 2 || !got.ChangedAt.Equal(t0.Add(2*time.Minute)) || !got.CheckedAt.Equal(t0.Add(3*time.Minute)) ||
		got.FailedJobs.Valid || got.HttpStatus.Int32 != 503 {
		t.Errorf("shop = %+v (the late ok answer must not win)", got)
	}
	var checks []map[string]any
	json.Unmarshal(got.Checks, &checks)
	if len(checks) != 1 || len([]rune(checks[0]["message"].(string))) != 500 {
		t.Errorf("checks = %d, message clipped to %d runes", len(checks), len([]rune(fmt.Sprint(checks[0]["message"]))))
	}
	if next, _ := h.q.GetAppHealth(ctx, nextID); next.Status != "ok" || next.FailedJobs.Int64 != 3 || next.Environment != "production" {
		t.Errorf("next = %+v", next)
	}
	// History: every answer once, late ones included.
	if n := h.count("SELECT count(*) FROM app_health_runs WHERE site_id = $1", shopID); n != 4 {
		t.Errorf("shop runs = %d, want 4", n)
	}
}

func TestReportOffersAgentUpdate(t *testing.T) {
	h := newHarness(t)
	c, id := h.enrolled("web-01")
	ctx := context.Background()
	h.pool.Exec(ctx, `UPDATE servers SET host = '{"arch": "x86_64"}' WHERE id = $1`, id)
	h.pool.Exec(ctx, `INSERT INTO agent_releases (version, arch, manifest, signature, sha256, size) VALUES ('10.0.0', 'amd64', '{"m":1}', '\x01', 'aa', 1)`)
	h.pool.Exec(ctx, `UPDATE agent_rollout SET target_version = '10.0.0', max_parallel = 1`)

	send := func(st *agentv1.UpdateStatus) *agentv1.AgentUpdate {
		resp, err := c.Report(ctx, &agentv1.ReportRequest{AgentVersion: "9.9.9", Envelopes: []*agentv1.Envelope{metricsEnv(t0, 1)}, UpdateStatus: st})
		if err != nil {
			t.Fatal(err)
		}
		return resp.GetInstructions().GetUpdate()
	}
	if u := send(nil); u != nil {
		t.Errorf("offered to an agent that sent no update status: %v", u)
	}
	u := send(&agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_IDLE})
	if u.GetVersion() != "10.0.0" || u.GetUrl() != "/download/10.0.0/copan-agent-linux-amd64" || string(u.GetManifest()) != `{"m":1}` {
		t.Fatalf("offer %v", u)
	}
	send(&agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_FAILED, Version: "10.0.0", Error: "sha256 mismatch"})
	var state, msg string
	var paused bool
	h.pool.QueryRow(ctx, `SELECT update_state, update_error FROM servers WHERE id = $1`, id).Scan(&state, &msg)
	h.pool.QueryRow(ctx, `SELECT paused FROM agent_rollout`).Scan(&paused)
	if state != "failed" || msg != "sha256 mismatch" || !paused {
		t.Errorf("state %q %q, paused %v", state, msg, paused)
	}
}
