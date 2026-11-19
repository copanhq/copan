// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package alerts

import (
	"context"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/copanhq/copan/internal/server/db"
)

func TestThresholdLevelAndValidate(t *testing.T) {
	th := Threshold{Warn: 85, Critical: 95}
	for v, want := range map[float64]int{80: 0, 85: 0, 85.1: 1, 95: 1, 95.5: 2} {
		if _, stage, _ := th.level(v); stage != want {
			t.Errorf("level(%v) = %d, want %d", v, stage, want)
		}
	}
	if _, stage, _ := (Threshold{Critical: 90}).level(89); stage != 0 {
		t.Error("warning off: 89 must not alert")
	}
	if got := th.describe("%"); got != "warning above 85%, critical above 95%" {
		t.Errorf("describe = %q", got)
	}
	cpu, _ := LookupThresholdMetric("cpu")
	net, _ := LookupThresholdMetric("net")
	disk, _ := LookupThresholdMetric("disk")
	for name, err := range map[string]error{
		"cpu over 100":        cpu.Validate(Threshold{Warn: 101, Window: time.Minute}),
		"critical below warn": cpu.Validate(Threshold{Warn: 90, Critical: 80, Window: time.Minute}),
		"no window":           cpu.Validate(Threshold{Warn: 90}),
		"window over a day":   cpu.Validate(Threshold{Warn: 90, Window: 25 * time.Hour}),
		"negative net":        net.Validate(Threshold{Warn: -1, Window: time.Minute}),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, err := range map[string]error{
		"defaults":            cpu.Validate(cpu.Default),
		"net 900 Mbit/s":      net.Validate(Threshold{Warn: 900, Critical: 5000, Window: 5 * time.Minute}),
		"off":                 net.Validate(Threshold{Window: time.Minute}),
		"disk without window": disk.Validate(Threshold{Warn: 80, Critical: 90}),
		"critical only":       cpu.Validate(Threshold{Critical: 99, Window: time.Minute}),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMetricThresholds(t *testing.T) {
	w := seed(t)
	ctx := context.Background()
	q := db.New(w.pool)
	partial := server(t, w.pool, "web-partial", now)
	series := func(server int64, name, tag string, v float64, span time.Duration) {
		for i := time.Duration(0); i < span; i += 30 * time.Second {
			metric(t, w.pool, server, now.Add(-i), name, tag, v)
		}
	}
	series(w.busy, "cpu.usage_pct", "", 92, 10*time.Minute)
	series(partial, "cpu.usage_pct", "", 99, 2*time.Minute) // not a full window: not judged
	series(w.busy, "mem.used_pct", "", 96, 5*time.Minute)
	series(w.busy, "net.rx_bytes_per_s", "eth0", 20_000_000, 5*time.Minute) // 160 Mbit/s
	series(w.busy, "net.tx_bytes_per_s", "eth0", 1_000_000, 5*time.Minute)  // 8 Mbit/s

	e := &Engine{Pool: w.pool, Rules: []Rule{MetricHigh{Metric: "cpu"}, MetricHigh{Metric: "mem"}, MetricHigh{Metric: "net"}, DiskFull{}}, Now: func() time.Time { return now }}
	openAlerts := func() []string {
		t.Helper()
		open, _ := q.ListOpenAlerts(ctx)
		var got []string
		for _, a := range open {
			got = append(got, a.Rule+" "+a.Severity+" "+a.Title)
		}
		sort.Strings(got)
		return got
	}
	want := func(step string, want ...string) {
		t.Helper()
		if got := openAlerts(); !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", step, got, want)
		}
	}
	set := func(server *int64, metric string, warn, critical float64, window time.Duration) {
		t.Helper()
		var sid any
		if server != nil {
			sid = *server
		}
		exec(t, w.pool, `INSERT INTO alert_thresholds (server_id, metric, warn, critical, window_seconds) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (server_id, metric) DO UPDATE SET warn = excluded.warn, critical = excluded.critical, window_seconds = excluded.window_seconds`,
			sid, metric, warn, critical, int(window/time.Second))
	}

	// Built-in defaults: CPU 85/95 over 10 min, memory 90/95 over 5, disk 85/95, network off.
	evaluate(t, e)
	want("built-in defaults",
		"cpu_high warning CPU 92% busy: web-busy",
		"disk_full critical Disk 97% full: / on web-busy",
		"disk_full warning Disk 91% full: /var on web-busy",
		"mem_high critical Memory 96% used: web-busy",
	)

	// Fleet network threshold on; the server's override raises CPU and disk.
	set(nil, "net", 100, 1000, 5*time.Minute)
	set(&w.busy, "cpu", 95, 0, 10*time.Minute)
	set(&w.busy, "disk", 98, 99, 0)
	sum, _ := evaluate(t, e)
	want("after settings",
		"mem_high critical Memory 96% used: web-busy",
		"net_high warning Network in 160 Mbit/s on eth0: web-busy",
	)
	if sum.Opened != 1 || sum.Resolved != 3 {
		t.Errorf("after settings: %+v", sum)
	}
	open, _ := q.ListOpenAlertsForRule(ctx, "net_high")
	if len(open) != 1 || open[0].Detail != "eth0 received 160.0 Mbit/s on average over 5 min (warning above 100 Mbit/s, critical above 1000 Mbit/s)" {
		t.Errorf("net alert: %+v", open)
	}

	// The override's own window: 2 minutes of 99% is enough for web-partial.
	set(&partial, "cpu", 90, 98, 2*time.Minute)
	evaluate(t, e)
	if got := openAlerts(); !slices.Contains(got, "cpu_high critical CPU 99% busy: web-partial") {
		t.Errorf("override window: %q", got)
	}

	// Warning → critical notifies again (escalated); same level again doesn't.
	set(nil, "net", 100, 150, 5*time.Minute)
	sum, queued := evaluate(t, e)
	if sum.Escalated != 1 || len(queued) != 2 { // ops + pager
		t.Errorf("net goes critical: %+v, queued %d", sum, len(queued))
	}
	if sum, queued := evaluate(t, e); sum.Escalated != 0 || len(queued) != 0 {
		t.Errorf("still critical: %+v, queued %d", sum, len(queued))
	}

	// Both levels 0: off.
	set(nil, "mem", 0, 0, 5*time.Minute)
	if sum, _ := evaluate(t, e); sum.Resolved != 1 {
		t.Errorf("memory off: %+v", sum)
	}
}
