// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package apphealth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/copanhq/copan/internal/agent/config"
)

const full = `{
  "status": "warn",
  "checks": [
    {"name": "database", "status": "ok", "duration_ms": 3},
    {"name": "queue", "status": "warn", "message": "12 jobs waiting"},
    {"name": "odd", "status": "purple"}
  ],
  "failed_jobs": 3, "queue_size": 12, "pending_migrations": 0,
  "scheduler_last_run_at": "2026-11-12T10:41:00Z",
  "debug": true, "environment": "production", "future_field": {"x": 1}
}`

func poller(t *testing.T, sites ...config.Site) *Poller {
	t.Helper()
	p := New(sites, "9.9.9")
	if p == nil {
		t.Fatal("New returned nil")
	}
	return p
}

func one(t *testing.T, h http.HandlerFunc, token string) Result {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	p := poller(t, config.Site{Domain: "shop.example.com", Path: "/var/www/shop", HealthURL: srv.URL + "/copan/health", HealthToken: token})
	s, err := p.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s.(Sample).Sites[0]
}

func TestHealthy(t *testing.T) {
	var got http.Header
	r := one(t, func(w http.ResponseWriter, req *http.Request) {
		got = req.Header.Clone()
		fmt.Fprint(w, full)
	}, "s3cret")
	if got.Get("Authorization") != "Bearer s3cret" || got.Get("Accept") != "application/json" || got.Get("User-Agent") != "copan-agent/9.9.9" {
		t.Errorf("request headers = %v", got)
	}
	if r.Status != Warn || r.HTTPStatus != 200 || r.Error != "" || r.Path != "/var/www/shop" || r.Domain != "shop.example.com" {
		t.Errorf("result = %+v", r)
	}
	if len(r.Checks) != 3 || r.Checks[0].Duration != 3*time.Millisecond || r.Checks[1].Message != "12 jobs waiting" || r.Checks[2].Status != Warn {
		t.Errorf("checks = %+v (an unknown status becomes warn)", r.Checks)
	}
	if *r.FailedJobs != 3 || *r.QueueSize != 12 || *r.PendingMigrations != 0 || !r.Debug || r.Environment != "production" ||
		!r.SchedulerLastRunAt.Equal(time.Date(2026, 11, 12, 10, 41, 0, 0, time.UTC)) {
		t.Errorf("fields = %+v", r)
	}

	// No queue, no scheduler: absent, not zero.
	r = one(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"status": "ok", "checks": []}`) }, "")
	if r.Status != OK || r.FailedJobs != nil || r.SchedulerLastRunAt != nil {
		t.Errorf("minimal = %+v", r)
	}
}

func TestUnhealthyAndUnreachable(t *testing.T) {
	var redirected atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Store(true) }))
	defer target.Close()

	for name, tc := range map[string]struct {
		h      http.HandlerFunc
		status string
		err    string
	}{
		"fail JSON on 503": {func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(503)
			fmt.Fprint(w, `{"status": "fail", "checks": [{"name": "database", "status": "fail", "message": "connection refused"}]}`)
		}, Fail, ""},
		"fail JSON on 200": {func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"status": "fail", "checks": []}`) }, Fail, ""},
		"500 HTML":         {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500); fmt.Fprint(w, "<h1>Whoops</h1>") }, Fail, "HTTP 500 without the health JSON"},
		"404":              {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }, Unreachable, "wrong health_url"},
		"redirect": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/login", http.StatusFound)
		}, Unreachable, "redirect to " + target.URL + "/login"},
		"HTML 200":   {func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>") }, Unreachable, "not the health JSON"},
		"bad status": {func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"status": "fine"}`) }, Unreachable, "not the health JSON"},
		"too big": {func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"status": "ok", "checks": [], "environment": "`+strings.Repeat("x", maxBody)+`"}`)
		}, Unreachable, "larger than 256 KiB"},
	} {
		r := one(t, tc.h, "")
		if r.Status != tc.status || !strings.Contains(r.Error, tc.err) {
			t.Errorf("%s: status %q error %q", name, r.Status, r.Error)
		}
	}
	if redirected.Load() {
		t.Error("followed a redirect")
	}

	// Slow: timed out, unreachable.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer slow.Close()
	p := poller(t, config.Site{Domain: "a.example.com", HealthURL: slow.URL})
	p.Client.Timeout = 100 * time.Millisecond
	s, _ := p.Collect(context.Background())
	if r := s.(Sample).Sites[0]; r.Status != Unreachable || r.Error == "" {
		t.Errorf("timeout: %+v", r)
	}

	// Nothing listening: unreachable, and the URL's token-ish query isn't repeated.
	p = poller(t, config.Site{Domain: "a.example.com", HealthURL: "http://127.0.0.1:1/health?key=T0K3N"})
	s, _ = p.Collect(context.Background())
	if r := s.(Sample).Sites[0]; r.Status != Unreachable || strings.Contains(r.Error, "T0K3N") || r.Error == "" {
		t.Errorf("refused: %+v", r)
	}
}

func TestPollsEverySiteIgnoringProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1") // would fail every request if used
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprintf(w, `{"status": "ok", "checks": [], "environment": %q}`, r.URL.Path)
	}))
	defer srv.Close()
	var sites []config.Site
	for i := range 20 {
		sites = append(sites, config.Site{Domain: fmt.Sprintf("s%d.example.com", i), HealthURL: fmt.Sprintf("%s/%d", srv.URL, i)})
	}
	sites = append(sites, config.Site{Domain: "no-health.example.com"})
	p := poller(t, sites...)
	if len(p.Targets) != 20 {
		t.Fatalf("targets = %d, want only the sites with health_url", len(p.Targets))
	}
	s, err := p.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range s.(Sample).Sites {
		if r.Status != OK || r.Environment != fmt.Sprintf("/%d", i) || r.Domain != fmt.Sprintf("s%d.example.com", i) {
			t.Errorf("site %d: %+v", i, r)
		}
	}
	if hits.Load() != 20 {
		t.Errorf("requests = %d", hits.Load())
	}
	if New([]config.Site{{Domain: "x.example.com"}}, "1") != nil {
		t.Error("New without any health_url should be nil")
	}
}
