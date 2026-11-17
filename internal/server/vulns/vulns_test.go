// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package vulns

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/db/dbtest"
	"github.com/copanhq/copan/internal/server/scope"
)

func TestCVSS3(t *testing.T) {
	for vector, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N": 6.4,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N": 3.1,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1, // typical XSS
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	} {
		got, err := CVSS3BaseScore(vector)
		if err != nil || got != want {
			t.Errorf("%s = %v (%v), want %v", vector, got, err, want)
		}
	}
	for _, bad := range []string{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "CVSS:3.1/AV:X/AC:L", "nope"} {
		if _, err := CVSS3BaseScore(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
	if Rating(9.8) != "critical" || Rating(7.0) != "high" || Rating(4.0) != "medium" || Rating(0.1) != "low" || Rating(0) != "unknown" {
		t.Error("Rating")
	}
}

func advisory(t *testing.T, js string) *Advisory {
	var a Advisory
	if err := json.Unmarshal([]byte(js), &a); err != nil {
		t.Fatal(err)
	}
	return &a
}

func TestAdvisoryHelpers(t *testing.T) {
	ghsa := advisory(t, `{"id": "GHSA-4mg9-vhxq-vm7j", "aliases": ["CVE-2024-29291"], "database_specific": {"severity": "MODERATE"},
		"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
		"affected": [{"package": {"ecosystem": "Packagist", "name": "laravel/framework"},
			"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "8.0.0"}, {"fixed": "8.83.28"}, {"introduced": "9.0.0"}, {"fixed": "9.52.17"}]}]},
			{"package": {"ecosystem": "Packagist", "name": "illuminate/database"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "8.83.28"}]}]}],
		"references": [{"type": "WEB", "url": "https://example.org/web"}, {"type": "ADVISORY", "url": "https://github.com/advisories/GHSA-4mg9-vhxq-vm7j"}]}`)
	sev, score, ok := SeverityOf(ghsa)
	if sev != SeverityMedium || !ok || score != 9.8 {
		t.Errorf("database rating wins over the vector: %s %v %v", sev, score, ok)
	}
	if got := FixedIn(ghsa, "composer", "laravel/framework"); !slices.Equal(got, []string{"8.83.28", "9.52.17"}) {
		t.Errorf("fixed = %v", got)
	}
	if AdvisoryURL(ghsa) != "https://github.com/advisories/GHSA-4mg9-vhxq-vm7j" || DisplayID(ghsa.ID, ghsa.Aliases) != "CVE-2024-29291" {
		t.Error("url / display id")
	}

	pysec := advisory(t, `{"id": "PYSEC-2024-1", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}],
		"affected": [{"package": {"ecosystem": "PyPI", "name": "Django"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "4.2.26"}]}]}]}`)
	if sev, score, _ := SeverityOf(pysec); sev != SeverityHigh || score != 8.8 {
		t.Errorf("vector only: %s %v", sev, score)
	}
	if got := FixedIn(pysec, "pypi", "django"); !slices.Equal(got, []string{"4.2.26"}) {
		t.Errorf("pypi names compare normalized: %v", got)
	}
	if AdvisoryURL(pysec) != "https://osv.dev/vulnerability/PYSEC-2024-1" {
		t.Error("fallback url")
	}
	if sev, _, ok := SeverityOf(advisory(t, `{"id": "X"}`)); sev != SeverityUnknown || ok {
		t.Error("no rating")
	}
	// A zero v3 score beside a database rating is not shown as 0.0.
	zero := advisory(t, `{"id": "GHSA-gv7v", "database_specific": {"severity": "HIGH"},
		"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}]}`)
	if sev, _, ok := SeverityOf(zero); sev != SeverityHigh || ok {
		t.Errorf("zero score: %s has-score=%v", sev, ok)
	}

	const v3 = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"                    // 8.8
	const v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" // 9.3
	for _, tt := range []struct {
		name, js string
		sev      string
		score    float64
		ok       bool
	}{
		{"v4 only, no rating: the v4 score rates it", `{"id": "A", "severity": [{"type": "CVSS_V4", "score": "` + v4 + `"}]}`, SeverityCritical, 9.3, true},
		{"v4 only, database rating wins", `{"id": "B", "database_specific": {"severity": "HIGH"}, "severity": [{"type": "CVSS_V4", "score": "` + v4 + `"}]}`, SeverityHigh, 9.3, true},
		{"v3 and v4: v3 is shown", `{"id": "C", "severity": [{"type": "CVSS_V4", "score": "` + v4 + `"}, {"type": "CVSS_V3", "score": "` + v3 + `"}]}`, SeverityHigh, 8.8, true},
		{"zero v3 beside v4: v4 is shown", `{"id": "D", "database_specific": {"severity": "HIGH"}, "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}, {"type": "CVSS_V4", "score": "` + v4 + `"}]}`, SeverityHigh, 9.3, true},
		{"broken v4 vector is ignored", `{"id": "E", "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N"}]}`, SeverityUnknown, 0, false},
	} {
		sev, score, ok := SeverityOf(advisory(t, tt.js))
		if sev != tt.sev || score != tt.score || ok != tt.ok {
			t.Errorf("%s: got %s %v %v, want %s %v %v", tt.name, sev, score, ok, tt.sev, tt.score, tt.ok)
		}
	}
}

// fakeOSV serves querybatch and vulns from maps; counts detail fetches.
type fakeOSV struct {
	byPURL  map[string][]VulnRef
	records map[string]string
	fetches atomic.Int32
	batches atomic.Int32
}

func (f *fakeOSV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/v1/querybatch":
		f.batches.Add(1)
		var req struct {
			Queries []struct {
				Package map[string]string `json:"package"`
			} `json:"queries"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		var res []map[string]any
		for _, q := range req.Queries {
			if strings.Contains(q.Package["purl"], "dev-") {
				http.Error(w, "invalid version", 400)
				return
			}
			res = append(res, map[string]any{"vulns": f.byPURL[q.Package["purl"]]})
		}
		json.NewEncoder(w).Encode(map[string]any{"results": res})
	case strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
		f.fetches.Add(1)
		rec, ok := f.records[strings.TrimPrefix(r.URL.Path, "/v1/vulns/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, rec)
	default:
		http.NotFound(w, r)
	}
}

const (
	laravelPURL = "pkg:composer/laravel/framework@8.83.27"
	guzzlePURL  = "pkg:composer/guzzlehttp/guzzle@7.5.0"
	sdkPURL     = "pkg:composer/example/sdk@dev-main"
	nextPURL    = "pkg:npm/next@15.5.4"
)

var mod1 = time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC)

func record(id, sev, pkg, fixed string, mod time.Time) string {
	return fmt.Sprintf(`{"id": %q, "summary": "bug in %s", "modified": %q, "aliases": ["CVE-%s"],
		"database_specific": {"severity": %q},
		"affected": [{"package": {"ecosystem": "Packagist", "name": %q}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": %q}]}]}]}`,
		id, pkg, mod.Format(time.RFC3339), id, sev, pkg, fixed)
}

// seedFleet: two live sites share laravel 8.83.27 (direct) and guzzle (transitive, dev on one).
func seedFleet(t *testing.T) (*pgxpool.Pool, int64, int64) {
	pool := dbtest.New(t)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO servers (name, host) VALUES ('web-01', '{"os": {"id": "ubuntu", "versionId": "20.04", "prettyName": "Ubuntu 20.04.6 LTS"}}'), ('web-02', NULL)`)
	exec(`INSERT INTO sites (server_id, key, domains, path, stack, runtime, framework_version, seen_at) VALUES
		(1, '/var/www/shop', '{shop.example.com}', '/var/www/shop', 'laravel', '{"php": "7.4"}', '8.83.27', now()),
		(2, '/var/www/crm', '{crm.example.com}', '/var/www/crm', 'laravel', '{"php": "8.3"}', '8.83.27', now()),
		(2, '/var/www/gone', '{gone.example.com}', '/var/www/gone', 'laravel', '{}', '', now())`)
	exec(`UPDATE sites SET gone_at = now() WHERE key = '/var/www/gone'`)
	exec(`INSERT INTO packages (purl, ecosystem, name, version) VALUES
		($1, 'composer', 'laravel/framework', '8.83.27'), ($2, 'composer', 'guzzlehttp/guzzle', '7.5.0'),
		($3, 'composer', 'example/sdk', 'dev-main'), ($4, 'npm', 'next', '15.5.4')`, laravelPURL, guzzlePURL, sdkPURL, nextPURL)
	exec(`INSERT INTO site_packages (site_id, package_id, direct, dev) VALUES
		(1, 1, true, false), (2, 1, true, false), (1, 2, false, false), (2, 2, false, true), (1, 3, true, false), (3, 4, true, false)`)
	return pool, 1, 2
}

func TestSync(t *testing.T) {
	pool, _, _ := seedFleet(t)
	f := &fakeOSV{
		byPURL: map[string][]VulnRef{
			laravelPURL: {{ID: "GHSA-crit", Modified: mod1}, {ID: "GHSA-low", Modified: mod1}},
			guzzlePURL:  {{ID: "GHSA-high", Modified: mod1}},
		},
		records: map[string]string{
			"GHSA-crit": record("GHSA-crit", "CRITICAL", "laravel/framework", "8.83.28", mod1),
			"GHSA-low":  record("GHSA-low", "LOW", "laravel/framework", "9.0.0", mod1),
			"GHSA-high": record("GHSA-high", "HIGH", "guzzlehttp/guzzle", "7.5.1", mod1),
		},
	}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Syncer{Pool: pool, OSV: &OSV{BaseURL: srv.URL, HTTP: srv.Client()}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()

	r, err := s.Sync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// next@15.5.4 is only on a gone site: not asked about. dev-main is skipped, not sent (OSV rejects it).
	if r.Packages != 3 || r.Affected != 2 || r.Advisories != 3 || f.batches.Load() != 1 {
		t.Errorf("first sync: %+v, batches %d", r, f.batches.Load())
	}

	q := db.New(pool)
	groups, err := FleetVulns(ctx, q, FleetFilter{Scope: scope.All()})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, g := range groups {
		var sites []string
		for _, a := range g.Sites {
			sites = append(sites, a.Site)
		}
		got = append(got, fmt.Sprintf("%s %s %s fixed=%v", g.Severity, g.Display, strings.Join(sites, ","), g.Sites[0].FixedIn))
	}
	want := []string{
		"critical CVE-GHSA-crit shop.example.com,crm.example.com fixed=[8.83.28]",
		"high CVE-GHSA-high shop.example.com fixed=[7.5.1]", // crm has guzzle only as dev
		"low CVE-GHSA-low shop.example.com,crm.example.com fixed=[9.0.0]",
	}
	if !slices.Equal(got, want) {
		t.Errorf("fleet vulns:\n got %q\nwant %q", got, want)
	}
	direct, _ := FleetVulns(ctx, q, FleetFilter{Scope: scope.All(), Severities: []string{SeverityCritical, SeverityHigh}, DirectOnly: true})
	if len(direct) != 1 || direct[0].ID != "CVE-GHSA-crit" {
		t.Errorf("direct high+: %+v", direct)
	}

	// Nothing is due again within the recheck window.
	if r, _ := s.Sync(ctx); r.Packages != 0 {
		t.Errorf("immediate resync asked about %d packages", r.Packages)
	}

	// A day later: one advisory withdrawn from laravel (OSV stops returning it),
	// one modified, guzzle unchanged → only the modified record is fetched again.
	mod2 := mod1.Add(24 * time.Hour)
	f.byPURL[laravelPURL] = []VulnRef{{ID: "GHSA-crit", Modified: mod2}}
	f.records["GHSA-crit"] = record("GHSA-crit", "CRITICAL", "laravel/framework", "8.83.29", mod2)
	before := f.fetches.Load()
	s.Recheck = time.Nanosecond
	if _, err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if n := f.fetches.Load() - before; n != 1 {
		t.Errorf("fetched %d advisories, want only the modified one", n)
	}
	groups, _ = FleetVulns(ctx, q, FleetFilter{Scope: scope.All()})
	if len(groups) != 2 || groups[0].Sites[0].FixedIn[0] != "8.83.29" {
		t.Errorf("after resync: %+v", groups)
	}
}

// The sync updates site_vulns itself, in the same transaction: no inventory
// is needed for a new or withdrawn advisory to show in the timeline.
func TestSyncTimeline(t *testing.T) {
	pool, _, _ := seedFleet(t)
	f := &fakeOSV{
		byPURL: map[string][]VulnRef{
			laravelPURL: {{ID: "GHSA-crit", Modified: mod1}, {ID: "GHSA-low", Modified: mod1}},
			guzzlePURL:  {{ID: "GHSA-high", Modified: mod1}},
		},
		records: map[string]string{
			"GHSA-crit": record("GHSA-crit", "CRITICAL", "laravel/framework", "8.83.28", mod1),
			"GHSA-low":  record("GHSA-low", "LOW", "laravel/framework", "9.0.0", mod1),
			"GHSA-high": record("GHSA-high", "HIGH", "guzzlehttp/guzzle", "7.5.1", mod1),
		},
	}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Syncer{Pool: pool, OSV: &OSV{BaseURL: srv.URL, HTTP: srv.Client()}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	timeline := func() []string {
		t.Helper()
		rows, err := pool.Query(ctx, `SELECT s.key, sv.vuln_id, sv.dev, coalesce(sv.close_reason, 'open')
			FROM site_vulns sv JOIN sites s ON s.id = sv.site_id ORDER BY s.key, sv.vuln_id`)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for rows.Next() {
			var key, vuln, state string
			var dev bool
			rows.Scan(&key, &vuln, &dev, &state)
			if dev {
				state += " dev"
			}
			out = append(out, key+" "+vuln+" "+state)
		}
		return out
	}

	if _, err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	// The gone site's next@15.5.4 is not asked about, so it has no rows.
	want := []string{
		"/var/www/crm GHSA-crit open", "/var/www/crm GHSA-high open dev", "/var/www/crm GHSA-low open",
		"/var/www/shop GHSA-crit open", "/var/www/shop GHSA-high open", "/var/www/shop GHSA-low open",
	}
	if got := timeline(); !slices.Equal(got, want) {
		t.Errorf("after first sync:\n got %q\nwant %q", got, want)
	}

	// Next day: OSV stops listing GHSA-low for laravel and marks GHSA-crit
	// withdrawn. Both close on both sites; guzzle's stays open.
	mod2 := mod1.Add(24 * time.Hour)
	f.byPURL[laravelPURL] = []VulnRef{{ID: "GHSA-crit", Modified: mod2}}
	f.records["GHSA-crit"] = strings.Replace(record("GHSA-crit", "CRITICAL", "laravel/framework", "8.83.28", mod2),
		`"modified"`, `"withdrawn": "2024-03-02T00:00:00Z", "modified"`, 1)
	s.Recheck = time.Nanosecond
	if _, err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	want = []string{
		"/var/www/crm GHSA-crit withdrawn", "/var/www/crm GHSA-high open dev", "/var/www/crm GHSA-low withdrawn",
		"/var/www/shop GHSA-crit withdrawn", "/var/www/shop GHSA-high open", "/var/www/shop GHSA-low withdrawn",
	}
	if got := timeline(); !slices.Equal(got, want) {
		t.Errorf("after withdrawal:\n got %q\nwant %q", got, want)
	}
}

// Per-server reconciles run side by side; a fleet-wide one waits for them.
func TestReconcileLock(t *testing.T) {
	pool, _, _ := seedFleet(t)
	ctx := context.Background()
	begin := func() (pgx.Tx, *db.Queries) {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return tx, db.New(tx)
	}
	txA, qa := begin()
	defer txA.Rollback(ctx)
	if _, _, err := Reconcile(ctx, qa, 1, time.Now()); err != nil {
		t.Fatal(err)
	}

	txC, qc := begin()
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, _, err := Reconcile(cctx, qc, 2, time.Now()); err != nil {
		t.Fatalf("second server's reconcile blocked by the first: %v", err)
	}
	txC.Commit(ctx)

	done := make(chan error, 1)
	go func() {
		txB, qb := begin()
		defer txB.Rollback(ctx)
		_, _, err := Reconcile(ctx, qb, 0, time.Now())
		if err == nil {
			err = txB.Commit(ctx)
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("fleet reconcile did not wait for a server's (err %v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := txA.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("fleet reconcile still blocked after the server's committed")
	}
}

func TestSameCVEFromTwoDatabasesIsOneVulnerability(t *testing.T) {
	pool, _, _ := seedFleet(t)
	ghsa := `{"id": "GHSA-frmv", "summary": "Readable GitHub summary", "modified": "2025-11-05T00:00:00Z", "aliases": ["CVE-2025-64459", "PYSEC-2025-108"],
		"database_specific": {"severity": "HIGH"},
		"affected": [{"package": {"ecosystem": "Packagist", "name": "laravel/framework"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "8.83.28"}]}]}]}`
	pysec := `{"id": "PYSEC-2025-108", "details": "An issue was discovered in …", "modified": "2025-11-05T00:00:00Z", "aliases": ["CVE-2025-64459", "GHSA-frmv"],
		"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
		"affected": [{"package": {"ecosystem": "Packagist", "name": "laravel/framework"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "8.83.29"}]}]}]}`
	f := &fakeOSV{
		byPURL:  map[string][]VulnRef{laravelPURL: {{ID: "GHSA-frmv", Modified: mod1}, {ID: "PYSEC-2025-108", Modified: mod1}}},
		records: map[string]string{"GHSA-frmv": ghsa, "PYSEC-2025-108": pysec},
	}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Syncer{Pool: pool, OSV: &OSV{BaseURL: srv.URL, HTTP: srv.Client()}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	groups, _ := FleetVulns(context.Background(), db.New(pool), FleetFilter{Scope: scope.All()})
	if len(groups) != 1 {
		t.Fatalf("groups = %d, want 1 for one CVE", len(groups))
	}
	g := groups[0]
	// Worst rating (critical from the 9.8 vector) wins; GitHub's summary; both fixes per site.
	if g.ID != "CVE-2025-64459" || g.Severity != SeverityCritical || g.Score != 9.8 || g.Summary != "Readable GitHub summary" ||
		len(g.Sites) != 2 || !slices.Equal(g.Sites[0].FixedIn, []string{"8.83.28", "8.83.29"}) {
		t.Errorf("merged = %+v", g)
	}
}

func TestSyncDetailFailureRetries(t *testing.T) {
	pool, _, _ := seedFleet(t)
	f := &fakeOSV{byPURL: map[string][]VulnRef{laravelPURL: {{ID: "GHSA-missing", Modified: mod1}}}, records: map[string]string{}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Syncer{Pool: pool, OSV: &OSV{BaseURL: srv.URL, HTTP: srv.Client()}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	if _, err := s.Sync(ctx); err == nil {
		t.Fatal("all detail fetches failed: want an error")
	}
	f.records["GHSA-missing"] = record("GHSA-missing", "HIGH", "laravel/framework", "8.83.28", mod1)
	if _, err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if g, _ := FleetVulns(ctx, db.New(pool), FleetFilter{Scope: scope.All()}); len(g) != 1 {
		t.Errorf("laravel must be retried after the failed fetch: %+v", g)
	}
}

func TestEOL(t *testing.T) {
	pool, _, _ := seedFleet(t)
	eol := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/products/php/":
			io.WriteString(w, `{"result": {"releases": [
				{"name": "8.4", "releaseDate": "2024-11-21", "isEol": false, "eolFrom": "2028-12-31", "latest": {"name": "8.4.14"}},
				{"name": "8.3", "releaseDate": "2023-11-23", "isEol": false, "eolFrom": "2027-12-31", "latest": {"name": "8.3.27"}},
				{"name": "7.4", "releaseDate": "2019-11-28", "isEol": true, "eolFrom": "2022-11-28", "latest": {"name": "7.4.33"}}]}}`)
		case "/products/laravel/":
			io.WriteString(w, `{"result": {"releases": [
				{"name": "12", "releaseDate": "2025-02-24", "isEol": false, "eolFrom": "2027-02-24", "latest": {"name": "12.36.1"}},
				{"name": "8", "releaseDate": "2020-09-08", "isEol": true, "eolFrom": "2023-01-24", "latest": {"name": "8.83.29"}}]}}`)
		case "/products/ubuntu/":
			io.WriteString(w, `{"result": {"releases": [
				{"name": "24.04", "releaseDate": "2024-04-25", "isLts": true, "isEol": false, "eolFrom": "2029-05-31", "latest": {"name": "24.04.3"}},
				{"name": "20.04", "releaseDate": "2020-04-23", "isLts": true, "isEol": false, "eolFrom": "2027-01-15", "latest": null}]}}`)
		case "/products/openssl/":
			io.WriteString(w, `{"result": {"releases": [
				{"name": "3.5", "releaseDate": "2025-04-08", "isLts": true, "isEol": false, "eolFrom": "2030-04-08", "latest": {"name": "3.5.4"}},
				{"name": "3.0", "releaseDate": "2021-09-07", "isLts": true, "isEol": true, "eolFrom": "2026-09-07", "latest": {"name": "3.0.18"}},
				{"name": "1.1.1", "releaseDate": "2018-09-11", "isLts": true, "isEol": true, "eolFrom": "2023-09-11", "latest": {"name": "1.1.1w"}}]}}`)
		default:
			http.NotFound(w, r) // other products: skipped with a warning
		}
	}))
	defer eol.Close()

	ctx := context.Background()
	// web-01: system OpenSSL 3.0, nginx (OpenResty-style) on its own 1.1.1.
	// web-02: LibreSSL, not tracked: no server row at all.
	if _, err := pool.Exec(ctx, `UPDATE servers SET host = host || '{"openssl": {"name": "openssl", "version": "3.0.13"},
		"nginx": {"version": "1.25.3.2", "tls": {"name": "openssl", "version": "1.1.1w"}}}' WHERE name = 'web-01'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE servers SET host = '{"os": {"id": "darwin"}, "openssl": {"name": "libressl", "version": "3.3.6"}}' WHERE name = 'web-02'`); err != nil {
		t.Fatal(err)
	}
	n, err := SyncEOL(ctx, pool, &EndOfLife{BaseURL: eol.URL, HTTP: eol.Client()}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil || n != 4 {
		t.Fatalf("sync: %d %v", n, err)
	}

	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	fleet, err := FleetEOL(ctx, db.New(pool), scope.All(), now)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range fleet {
		for _, s := range e.Statuses {
			got = append(got, fmt.Sprintf("%s %s %s=%s latest=%s", e.ServerName, e.Site, s.Name(), s.Status, s.Latest))
		}
	}
	want := []string{
		"web-01 Ubuntu 20.04.6 LTS Ubuntu 20.04=soon latest=24.04.3", // ends 2027-01-15: within 180 days
		"web-01 Ubuntu 20.04.6 LTS OpenSSL 3.0=eol latest=3.5.4",
		"web-01 Ubuntu 20.04.6 LTS OpenSSL (nginx) 1.1.1=eol latest=3.5.4",
		"web-01 shop.example.com PHP 7.4=eol latest=8.4.14",
		"web-01 shop.example.com Laravel 8=eol latest=12.36.1",
		"web-02 crm.example.com PHP 8.3=supported latest=8.4.14",
		"web-02 crm.example.com Laravel 8=eol latest=12.36.1",
	}
	if !slices.Equal(got, want) {
		t.Errorf("fleet eol:\n got %q\nwant %q", got, want)
	}

	cat, _ := LoadCatalog(ctx, db.New(pool))
	for _, c := range []struct {
		comp Component
		want string
	}{
		{Component{Product: runtimeProducts["php"], Version: "8.4.1"}, EOLSupported},   // major.minor from a full version
		{Component{Product: frameworkProducts["laravel"], Version: "12.0.1"}, EOLSoon}, // falls back to major; ends 2027-02-24, within 180 days
		{Component{Product: runtimeProducts["php"], Version: "5.6"}, EOLUnknown},       // cycle not listed
		{Component{Product: runtimeProducts["node"], Version: "22.11"}, EOLUnknown},    // product not synced
		{Component{Product: opensslProduct, Version: "3.5.4"}, EOLSupported},
		{Component{Product: opensslProduct, Version: "1.1.1f"}, EOLEnded},        // 1.x cycles are major.minor.patch, letter dropped
		{Component{Product: opensslProduct, Version: "1.0.2k-fips"}, EOLUnknown}, // 1.0.2 not listed; must not match "1.0" or "1"
	} {
		if s := cat.Status(c.comp, now); s.Status != c.want {
			t.Errorf("%s %s = %s, want %s", c.comp.Product.Slug, c.comp.Version, s.Status, c.want)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	in := []string{"16.0.7", "9.52.17", "15.5.7", "10.50.4", "15.10.0", "15.6.0-canary.59"}
	slices.SortFunc(in, CompareVersions)
	want := []string{"9.52.17", "10.50.4", "15.5.7", "15.6.0-canary.59", "15.10.0", "16.0.7"}
	if !slices.Equal(in, want) {
		t.Errorf("got %v", in)
	}
}
