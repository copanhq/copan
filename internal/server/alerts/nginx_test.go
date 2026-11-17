// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package alerts

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/db/dbtest"
	"github.com/copanhq/copan/internal/server/notify"
)

func TestServerErrorSpike(t *testing.T) {
	pool := dbtest.New(t)
	exec(t, pool, `CREATE FUNCTION digest_stub(text) RETURNS bytea LANGUAGE sql AS $$ SELECT convert_to($1, 'UTF8') $$`) // for server()
	ctx := context.Background()
	srv := server(t, pool, "web-01", now)
	// minutes: requests and 5xx in each of the last n minutes, newest ending ago.
	minutes := func(vhost string, n int, ago time.Duration, requests, errors int) {
		for i := range n {
			exec(t, pool, `INSERT INTO nginx_traffic (time, server_id, vhost, requests, status_5xx) VALUES ($1, $2, $3, $4, $5)`,
				now.Add(-ago-time.Duration(i)*time.Minute).Truncate(time.Minute), srv, vhost, requests, errors)
		}
	}
	minutes("burning.example.com", 5, time.Minute, 100, 40) // 40%: critical
	minutes("_", 5, time.Minute, 100, 8)                    // 8%: warning
	minutes("quiet.example.com", 5, time.Minute, 3, 3)      // 100% of 15: too few requests
	minutes("ok.example.com", 5, time.Minute, 1000, 2)      // 0.2%
	minutes("old.example.com", 5, 30*time.Minute, 100, 90)  // outside the window

	r := ServerErrorSpike{Window: 6 * time.Minute, MinRequests: 50, MinErrors: 10, Warn: 0.05, Critical: 0.25, Fresh: 5 * time.Minute}
	fs, err := r.Evaluate(ctx, db.New(pool), now)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Finding{}
	for _, f := range fs {
		got[f.Subject] = f
	}
	sub := func(vhost string) string { return "server:" + strconv.FormatInt(srv, 10) + ":nginx:" + vhost }
	if len(got) != 2 {
		t.Errorf("findings = %+v, want burning and the default server", fs)
	}
	if f := got[sub("burning.example.com")]; f.Severity != notify.SeverityCritical || f.Title != "5xx errors: burning.example.com on web-01" ||
		!strings.HasPrefix(f.Detail, "40% of requests failed with 5xx (200 of 500)") || f.ServerID != srv {
		t.Errorf("burning = %+v", f)
	}
	if f := got[sub("_")]; f.Severity != notify.SeverityWarning || f.Title != "5xx errors: the default server on web-01" {
		t.Errorf("default server = %+v", f)
	}
	found := false
	for _, d := range Defaults() {
		found = found || d.Name() == "nginx_5xx"
	}
	if !found {
		t.Error("nginx_5xx is not a default rule")
	}
}
