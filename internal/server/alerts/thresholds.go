// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package alerts

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/notify"
)

// Threshold is when a server metric alerts: above Warn a warning, above
// Critical critical; 0 turns a level off, both 0 the alert. The average over
// Window is judged (0: the latest sample, for disk).
type Threshold struct {
	Warn, Critical float64
	Window         time.Duration
}

func (t Threshold) Off() bool { return t.Warn <= 0 && t.Critical <= 0 }

// level grades v: stage 1 warning, stage 2 critical, so an alert that goes
// critical notifies again.
func (t Threshold) level(v float64) (severity string, stage int, ok bool) {
	switch {
	case t.Critical > 0 && v > t.Critical:
		return notify.SeverityCritical, 2, true
	case t.Warn > 0 && v > t.Warn:
		return notify.SeverityWarning, 1, true
	}
	return "", 0, false
}

// describe: "warning above 85%, critical above 95%".
func (t Threshold) describe(unit string) string {
	var parts []string
	if t.Warn > 0 {
		parts = append(parts, "warning above "+num(t.Warn)+unit)
	}
	if t.Critical > 0 {
		parts = append(parts, "critical above "+num(t.Critical)+unit)
	}
	return strings.Join(parts, ", ")
}

// minutes: "10 min", "2 h", "90 min".
func minutes(d time.Duration) string {
	if d >= time.Hour && d%time.Hour == 0 {
		return fmt.Sprintf("%d h", d/time.Hour)
	}
	return fmt.Sprintf("%d min", d/time.Minute)
}

func num(v float64) string {
	return strings.TrimSuffix(strings.TrimRight(fmt.Sprintf("%.1f", v), "0"), ".")
}

// ThresholdMetric is one metric an admin can set thresholds for.
type ThresholdMetric struct {
	Key      string // alert_thresholds.metric
	Label    string
	Unit     string  // "%" or " Mbit/s"
	Max      float64 // highest valid threshold; 0: no limit
	Windowed bool    // judged as an average over Threshold.Window
	Default  Threshold
}

// ThresholdMetrics are the settable metrics and their built-in defaults.
// Network is off by default: what's a lot depends on the server's uplink.
var ThresholdMetrics = []ThresholdMetric{
	{Key: "cpu", Label: "CPU", Unit: "%", Max: 100, Windowed: true, Default: Threshold{Warn: 85, Critical: 95, Window: 10 * time.Minute}},
	{Key: "mem", Label: "Memory", Unit: "%", Max: 100, Windowed: true, Default: Threshold{Warn: 90, Critical: 95, Window: 5 * time.Minute}},
	{Key: "disk", Label: "Disk", Unit: "%", Max: 100, Default: Threshold{Warn: 85, Critical: 95}},
	{Key: "net", Label: "Network", Unit: " Mbit/s", Windowed: true, Default: Threshold{Window: 5 * time.Minute}},
}

// LookupThresholdMetric finds a metric by key.
func LookupThresholdMetric(key string) (ThresholdMetric, bool) {
	i := slices.IndexFunc(ThresholdMetrics, func(m ThresholdMetric) bool { return m.Key == key })
	if i < 0 {
		return ThresholdMetric{}, false
	}
	return ThresholdMetrics[i], true
}

// Validate checks a threshold an admin entered for m.
func (m ThresholdMetric) Validate(t Threshold) error {
	for _, v := range []float64{t.Warn, t.Critical} {
		if v < 0 || v != v || (m.Max > 0 && v > m.Max) {
			if m.Max > 0 {
				return fmt.Errorf("%s thresholds must be between 0 and %s%s", m.Label, num(m.Max), m.Unit)
			}
			return fmt.Errorf("%s thresholds must be 0 or more", m.Label)
		}
	}
	if t.Warn > 0 && t.Critical > 0 && t.Critical <= t.Warn {
		return fmt.Errorf("%s: critical must be above warning", m.Label)
	}
	if m.Windowed && (t.Window < time.Minute || t.Window > 24*time.Hour) {
		return fmt.Errorf("%s: sustained for must be between 1 and 1440 minutes", m.Label)
	}
	return nil
}

// thresholds are a metric's effective settings: the fleet default (stored
// or built in) and per-server overrides.
type thresholds struct {
	fleet   Threshold
	servers map[int64]Threshold
}

func loadThresholds(ctx context.Context, q *db.Queries, m ThresholdMetric) (thresholds, error) {
	rows, err := q.AlertThresholdsForMetric(ctx, m.Key)
	if err != nil {
		return thresholds{}, err
	}
	ts := thresholds{fleet: m.Default, servers: map[int64]Threshold{}}
	for _, r := range rows {
		t := Threshold{Warn: r.Warn, Critical: r.Critical, Window: time.Duration(r.WindowSeconds) * time.Second}
		if !m.Windowed {
			t.Window = 0
		} else if t.Window <= 0 {
			t.Window = m.Default.Window
		}
		if r.ServerID.Valid {
			ts.servers[r.ServerID.Int64] = t
		} else {
			ts.fleet = t
		}
	}
	return ts, nil
}

func (ts thresholds) of(serverID int64) Threshold {
	if t, ok := ts.servers[serverID]; ok {
		return t
	}
	return ts.fleet
}

// windows are the distinct averaging windows in use, one query each.
func (ts thresholds) windows() []time.Duration {
	ws := []time.Duration{ts.fleet.Window}
	for _, t := range ts.servers {
		if !slices.Contains(ws, t.Window) {
			ws = append(ws, t.Window)
		}
	}
	return ws
}

// MetricHigh: a server's CPU, memory or network averaged above its
// threshold for the whole window (Settings → Alert thresholds). Servers whose
// samples don't cover most of the window, or that stopped reporting (agent
// silent's alert), aren't judged.
type MetricHigh struct{ Metric string } // "cpu", "mem" or "net"

func (r MetricHigh) Name() string { return r.Metric + "_high" }

func (r MetricHigh) Evaluate(ctx context.Context, q *db.Queries, now time.Time) ([]Finding, error) {
	m, ok := LookupThresholdMetric(r.Metric)
	if !ok || !m.Windowed {
		return nil, fmt.Errorf("no windowed threshold metric %q", r.Metric)
	}
	ts, err := loadThresholds(ctx, q, m)
	if err != nil {
		return nil, err
	}
	names := map[string][]string{"cpu": {"cpu.usage_pct"}, "mem": {"mem.used_pct"}, "net": {"net.rx_bytes_per_s", "net.tx_bytes_per_s"}}[r.Metric]
	var out []Finding
	for _, w := range ts.windows() {
		since := now.Add(-w)
		rows, err := q.MetricAverages(ctx, db.MetricAveragesParams{Since: since, Names: names})
		if err != nil {
			return nil, err
		}
		for _, a := range rows {
			t := ts.of(a.ServerID)
			// Full window: samples from its first fifth (a minute for short ones: they come every 30s).
			if t.Window != w || t.Off() || a.FirstSample.After(since.Add(max(w/5, time.Minute))) || a.LastSample.Before(now.Add(-3*time.Minute)) {
				continue
			}
			f, ok := metricFinding(r.Metric, m, t, a)
			if ok {
				out = append(out, f)
			}
		}
	}
	return out, nil
}

func metricFinding(metric string, m ThresholdMetric, t Threshold, a db.MetricAveragesRow) (Finding, bool) {
	v := a.AvgValue
	if metric == "net" {
		v = v * 8 / 1e6 // bytes/s → Mbit/s
	}
	sev, stage, ok := t.level(v)
	if !ok {
		return Finding{}, false
	}
	f := Finding{Severity: sev, Stage: stage, ServerID: a.ServerID}
	over := fmt.Sprintf("over %s (%s)", minutes(t.Window), t.describe(m.Unit))
	switch metric {
	case "cpu":
		f.Subject = fmt.Sprintf("server:%d:cpu", a.ServerID)
		f.Title = fmt.Sprintf("CPU %.0f%% busy: %s", v, a.ServerName)
		f.Detail = fmt.Sprintf("CPU usage averaged %.1f%% %s", v, over)
	case "mem":
		f.Subject = fmt.Sprintf("server:%d:mem", a.ServerID)
		f.Title = fmt.Sprintf("Memory %.0f%% used: %s", v, a.ServerName)
		f.Detail = fmt.Sprintf("memory in use averaged %.1f%% %s", v, over)
	case "net":
		dir, verb := "in", "received"
		if a.Name == "net.tx_bytes_per_s" {
			dir, verb = "out", "sent"
		}
		f.Subject = fmt.Sprintf("server:%d:net:%s:%s", a.ServerID, a.Tag, dir)
		f.Title = fmt.Sprintf("Network %s %s Mbit/s on %s: %s", dir, num(v), a.Tag, a.ServerName)
		f.Detail = fmt.Sprintf("%s %s %.1f Mbit/s on average %s", a.Tag, verb, v, over)
	}
	return f, true
}
