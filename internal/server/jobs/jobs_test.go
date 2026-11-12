// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package jobs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/copanhq/copan/internal/server/alerts"
	"github.com/copanhq/copan/internal/server/checks"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/db/dbtest"
	"github.com/copanhq/copan/internal/server/outdated"
	"github.com/copanhq/copan/internal/server/secrets"
	"github.com/copanhq/copan/internal/server/vulns"
)

type inbox struct {
	mu    sync.Mutex
	texts []string
}

func (b *inbox) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var m struct {
		Text string `json:"text"`
	}
	json.NewDecoder(r.Body).Decode(&m)
	b.mu.Lock()
	b.texts = append(b.texts, m.Text)
	b.mu.Unlock()
	fmt.Fprint(w, `{"ok": true}`)
}

func (b *inbox) has(sub string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, t := range b.texts {
		if strings.Contains(t, sub) {
			return true
		}
	}
	return false
}

func waitFor(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestPipeline: a site goes down and comes back; River schedules and runs the
// checks, the rule opens and resolves the alert, Telegram gets both messages.
func TestPipeline(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	if _, err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := Validate(ctx, pool); err != nil {
		t.Fatal(err)
	}

	// The monitored site: 502 until told otherwise.
	var status atomic.Int32
	status.Store(http.StatusBadGateway)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(int(status.Load())) }))
	defer site.Close()
	tg := &inbox{}
	tgSrv := httptest.NewServer(tg)
	defer tgSrv.Close()
	rdap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"services": []}`) }))
	defer rdap.Close()

	var server int64
	pool.QueryRow(ctx, `INSERT INTO servers (name) VALUES ('web-01') RETURNING id`).Scan(&server)
	if _, err := pool.Exec(ctx, `INSERT INTO sites (server_id, key, domains, stack, seen_at) VALUES ($1, '/var/www/shop', '{shop.example.com}', 'laravel', now())`, server); err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf(`{"bot_token": "123456789:AAEhBOweik6ad9r_QXMENQjcrGbqCr4K-ra", "chat_id": "-100", "api_url": %q}`, tgSrv.URL)
	box, _ := secrets.New(bytes.Repeat([]byte{9}, 32))
	sealed, err := box.Seal(secrets.ChannelConfig, json.RawMessage(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.New(pool).CreateChannel(ctx, db.CreateChannelParams{Name: "ops", Type: "telegram", Config: sealed, MinSeverity: "warning"}); err != nil {
		t.Fatal(err)
	}

	// Every connection goes to the test site; nothing listens on 443, so
	// uptime falls back to http and SSL is "unknown". RDAP has no services,
	// WHOIS and DNS are unreachable: domain and DNS are "unknown". Only "site
	// down" can fire.
	chk := checks.New()
	var d net.Dialer
	chk.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasSuffix(addr, ":80") {
			return d.DialContext(ctx, network, site.Listener.Addr().String())
		}
		return d.DialContext(ctx, network, "127.0.0.1:1")
	}
	chk.RDAPBootstrapURL = rdap.URL
	chk.WHOISRootServer = "127.0.0.1:1"
	// No DNS from tests: the dns and dns_zone checks come out "unknown".
	chk.DNSTLD = func(context.Context, string) ([]string, error) { return nil, errors.New("no DNS in tests") }

	client, err := NewClient(Deps{
		Pool: pool, Checker: chk, Rules: alerts.Defaults(), Secrets: box,
		Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		ScheduleEvery: 200 * time.Millisecond, EvaluateEvery: 200 * time.Millisecond,
		Due: func(db.Check, time.Time) bool { return true },
		// No real network in tests: OSV and endoflife.date are unreachable.
		OSV:      &vulns.OSV{BaseURL: "http://127.0.0.1:1", HTTP: http.DefaultClient},
		Registry: &outdated.Registry{Packagist: "http://127.0.0.1:1", NPM: "http://127.0.0.1:1", PyPI: "http://127.0.0.1:1", HTTP: http.DefaultClient},
		EOL:      &vulns.EndOfLife{BaseURL: "http://127.0.0.1:1", HTTP: http.DefaultClient},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		client.Stop(sctx)
	}()

	defer func() {
		if t.Failed() {
			dump(t, pool)
		}
	}()
	waitFor(t, "site down alert in Telegram", 30*time.Second, func() bool { return tg.has("Site down: shop.example.com") })
	if !tg.has("HTTP 502") || !tg.has("CRITICAL") {
		t.Errorf("message lacks detail: %q", tg.texts)
	}

	status.Store(http.StatusOK)
	waitFor(t, "resolved message", 30*time.Second, func() bool { return tg.has("RESOLVED") })

	q := db.New(pool)
	all, _ := q.ListRecentAlerts(ctx, 10)
	var siteDown []db.Alert
	for _, a := range all {
		if a.Rule == "site_down" {
			siteDown = append(siteDown, a)
		}
	}
	if len(siteDown) != 1 || siteDown[0].State != "resolved" {
		t.Fatalf("site_down alerts = %+v", siteDown)
	}
	// The worker marks a delivery sent only after Telegram has answered, so the
	// message can arrive a moment before the row changes: wait for the row.
	var dels []db.AlertDelivery
	waitFor(t, "both deliveries marked sent", 10*time.Second, func() bool {
		dels, _ = q.ListDeliveries(ctx, siteDown[0].ID)
		return len(dels) == 2 && dels[0].Status == "sent" && dels[1].Status == "sent"
	})
	cs, _ := q.ListActiveChecks(ctx)
	var types []string
	for _, c := range cs {
		types = append(types, c.Type+":"+c.Target+"="+c.Status)
	}
	if len(cs) != 5 {
		t.Errorf("checks = %v, want uptime+ssl+dns for shop.example.com and domain+dns_zone for example.com", types)
	}
	t.Logf("checks: %v; telegram got %d messages", types, len(tg.texts))
}

// dump prints the pipeline's state when the test fails.
func dump(t *testing.T, pool *pgxpool.Pool) {
	for _, q := range []string{
		`SELECT kind, state, attempt, coalesce(errors::text, '') FROM river_job ORDER BY id DESC LIMIT 15`,
		`SELECT type, target, status, fail_count, message FROM checks`,
		`SELECT rule, state, title FROM alerts`,
		`SELECT alert_id, event, status, error FROM alert_deliveries`,
	} {
		rows, err := pool.Query(context.Background(), q)
		if err != nil {
			t.Logf("%s: %v", q, err)
			continue
		}
		t.Logf("== %s", q)
		for rows.Next() {
			vals, _ := rows.Values()
			t.Logf("   %v", vals)
		}
		rows.Close()
	}
}
