// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package outdated

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/db/dbtest"
)

func TestClassify(t *testing.T) {
	byMajor := map[string]string{"10": "10.48.29", "11": "11.46.1", "12": "12.3.0", "0.24": "0.24.9", "0.25": "0.25.2"}
	for _, tc := range []struct{ current, latest, same, kind string }{
		{"v11.31.0", "12.3.0", "11.46.1", Major},
		{"11.46.1", "11.46.1", "11.46.1", UpToDate},
		{"12.1.0", "12.3.0", "12.3.0", Minor},
		{"12.3.0", "12.3.4", "12.3.0", Patch},
		{"12.4.0-beta1", "12.3.0", "12.3.0", UpToDate}, // ahead of the latest stable
		{"0.24.1", "0.25.2", "0.24.9", Major},          // 0.x: a minor is a major
		{"0.25.0", "0.25.2", "0.25.2", Patch},
		{"dev-main", "12.3.0", "", UpToDate}, // not a release: nothing to compare
		{"9.5.0", "12.3.0", "", Major},       // no release of 9 known
	} {
		u := Classify(tc.current, tc.latest, byMajor)
		if u.Kind != tc.kind || u.LatestSameMajor != tc.same || u.Latest != tc.latest {
			t.Errorf("Classify(%s, %s) = %+v, want kind %q same %q", tc.current, tc.latest, u, tc.kind, tc.same)
		}
	}
	if u := Classify("1.0.0", "", byMajor); u.Kind != UpToDate {
		t.Errorf("unknown latest: %+v", u)
	}
}

// fakeRegistries serves one package per registry, as the real ones do.
func fakeRegistries(t *testing.T, hits *atomic.Int32) *Registry {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch {
		case r.URL.Path == "/p2/laravel/framework.json":
			// Minified: each entry repeats the keys that changed.
			fmt.Fprint(w, `{"minified": "composer/2.0", "packages": {"laravel/framework": [
				{"name": "laravel/framework", "version": "v12.0.0-beta1", "version_normalized": "12.0.0.0-beta1"},
				{"version": "v11.46.1", "version_normalized": "11.46.1.0"},
				{"version": "v11.9.0", "version_normalized": "11.9.0.0"},
				{"version": "v10.48.29", "version_normalized": "10.48.29.0"},
				{"version": "v11.46.2-RC1", "version_normalized": "11.46.2.0-RC1"}]}}`)
		case r.URL.EscapedPath() == "/@inertiajs%2Freact":
			if r.Header.Get("Accept") != "application/vnd.npm.install-v1+json" {
				t.Errorf("npm Accept = %q, want the abbreviated metadata", r.Header.Get("Accept"))
			}
			fmt.Fprint(w, `{"name": "@inertiajs/react", "dist-tags": {"latest": "2.0.11", "next": "3.0.0-beta.2"},
				"versions": {"1.3.0": {}, "2.0.11": {}, "2.1.0": {}, "3.0.0-beta.2": {}}}`)
		case r.URL.Path == "/pypi/django/json":
			fmt.Fprint(w, `{"info": {"version": "5.2.8"}, "releases": {
				"4.2.26": [{"yanked": false}], "5.2.8": [{"yanked": false}], "5.2.9": [{"yanked": true}],
				"6.0rc1": [{"yanked": false}], "5.1.4": [], "5.1.3.post1": [{"yanked": false}]}}`)
		case r.URL.Path == "/pypi/broken/json":
			w.WriteHeader(http.StatusBadGateway)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return &Registry{Packagist: srv.URL, NPM: srv.URL, PyPI: srv.URL, HTTP: srv.Client()}
}

func TestRegistries(t *testing.T) {
	var hits atomic.Int32
	r := fakeRegistries(t, &hits)
	ctx := context.Background()
	for _, tc := range []struct {
		eco, name, latest string
		byMajor           map[string]string
	}{
		{"composer", "laravel/framework", "11.46.1", map[string]string{"10": "10.48.29", "11": "11.46.1"}},
		// npm's "latest" tag wins over a higher version on another line.
		{"npm", "@inertiajs/react", "2.0.11", map[string]string{"1": "1.3.0", "2": "2.1.0"}},
		// Yanked, file-less and pre-releases don't count; post-releases do.
		{"pypi", "django", "5.2.8", map[string]string{"4": "4.2.26", "5": "5.2.8"}},
	} {
		rel, err := r.Lookup(ctx, tc.eco, tc.name)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		got, _ := json.Marshal(rel.ByMajor)
		want, _ := json.Marshal(tc.byMajor)
		if rel.Latest != tc.latest || string(got) != string(want) {
			t.Errorf("%s = %s %s, want %s %s", tc.name, rel.Latest, got, tc.latest, want)
		}
	}
	if _, err := r.Lookup(ctx, "composer", "acme/private"); !errors.Is(err, ErrNotFound) {
		t.Errorf("private package: %v", err)
	}
	if _, err := r.Lookup(ctx, "pypi", "broken"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("registry error: %v (must be retried, not stored as not found)", err)
	}
}

func TestSync(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO servers (name) VALUES ('web-01')`)
	exec(`INSERT INTO sites (server_id, key, domains, stack, seen_at, gone_at) VALUES
		(1, '/a', '{a.example.com}', 'laravel', now(), NULL), (1, '/b', '{b.example.com}', 'laravel', now(), now())`)
	exec(`INSERT INTO packages (purl, ecosystem, name, version) VALUES
		('pkg:composer/laravel/framework@11.9.0', 'composer', 'laravel/framework', '11.9.0'),
		('pkg:composer/acme/private@1.0.0', 'composer', 'acme/private', '1.0.0'),
		('pkg:pypi/broken@1.0', 'pypi', 'broken', '1.0'),
		('pkg:composer/guzzlehttp/guzzle@7.8.0', 'composer', 'guzzlehttp/guzzle', '7.8.0'),
		('pkg:npm/left-pad@1.3.0', 'npm', 'left-pad', '1.3.0')`)
	// Direct on the live site: framework, private, broken. Transitive: guzzle.
	// left-pad is direct only on the removed site.
	exec(`INSERT INTO site_packages (site_id, package_id, direct, dev) SELECT 1, id, name <> 'guzzlehttp/guzzle', false FROM packages WHERE name <> 'left-pad'`)
	exec(`INSERT INTO site_packages (site_id, package_id, direct, dev) SELECT 2, id, true, false FROM packages WHERE name = 'left-pad'`)

	var hits atomic.Int32
	now := time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC)
	s := &Syncer{Pool: pool, Registry: fakeRegistries(t, &hits), Now: func() time.Time { return now }}
	r, err := s.Sync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if r.Checked != 2 || r.NotFound != 1 || r.Failed != 1 || hits.Load() != 3 {
		t.Errorf("first sync = %+v, %d requests (want framework, private, broken only)", r, hits.Load())
	}
	q := db.New(pool)
	rows, _ := q.PackageLatestFor(ctx, db.PackageLatestForParams{Ecosystems: []string{"composer", "composer", "pypi"}, Names: []string{"laravel/framework", "acme/private", "broken"}})
	got := map[string]string{}
	for _, l := range rows {
		got[l.Name] = l.Latest + "|" + l.Error + "|" + string(l.ByMajor)
	}
	if got["laravel/framework"] != `11.46.1||{"10": "10.48.29", "11": "11.46.1"}` || got["acme/private"] != "|not in the registry|{}" {
		t.Errorf("stored = %q", got)
	}
	if _, ok := got["broken"]; ok {
		t.Error("a failed lookup was stored: it must be retried next run")
	}

	// Within the recheck window only the failed one is asked again.
	hits.Store(0)
	now = now.Add(time.Hour)
	if r, _ := s.Sync(ctx); r.Checked != 0 || r.Failed != 1 || hits.Load() != 1 {
		t.Errorf("an hour later = %+v, %d requests", r, hits.Load())
	}
	hits.Store(0)
	now = now.Add(20 * time.Hour)
	if r, _ := s.Sync(ctx); r.Checked != 2 || hits.Load() != 3 {
		t.Errorf("a day later = %+v, %d requests", r, hits.Load())
	}
	if strings.Contains(fmt.Sprint(got), "guzzle") {
		t.Error("a transitive dependency was looked up")
	}
}
