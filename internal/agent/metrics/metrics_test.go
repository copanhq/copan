// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package metrics

import (
	"context"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v4/load"
)

var t0 = time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

func reading(sec int, uptime uint64, cpu cpuTimes, rx, tx uint64) raw {
	return raw{
		time:   t0.Add(time.Duration(sec) * time.Second),
		uptime: uptime,
		cpu:    &cpu,
		cores:  4,
		load:   &load.AvgStat{Load1: 1.234, Load5: 0.5, Load15: 0.25},
		mem:    &memStat{total: 8 << 30, available: 2 << 30},
		swap:   &memStat{total: 0},
		disks: []diskStat{
			{mount: "/", usedPct: 86.456, inodesPct: 12.5, inodesTotal: 1000, free: 10 << 30},
			{mount: "/data", usedPct: 40, inodesTotal: 0, free: 100 << 30}, // btrfs: no inode limit
		},
		net:   map[string]netCount{"eth0": {rx: rx, tx: tx}},
		procs: 212,
	}
}

func get(t *testing.T, s Sample, name, tag string) float64 {
	t.Helper()
	v, ok := s.Get(name, tag)
	if !ok {
		t.Fatalf("%s{%s} missing in %+v", name, tag, s.Metrics)
	}
	return v
}

func absent(t *testing.T, s Sample, names ...string) {
	t.Helper()
	for _, m := range s.Metrics {
		for _, n := range names {
			if m.Name == n {
				t.Errorf("%s should be absent, got %v", n, m)
			}
		}
	}
}

func TestBuildFirstSample(t *testing.T) {
	s := build(nil, reading(0, 1000, cpuTimes{total: 400, idle: 300}, 1000, 500))
	absent(t, s, CPUUsage, CPUIOWait, CPUSteal, NetRx, NetTx, SwapUsed)

	for _, c := range []struct {
		name, tag string
		want      float64
	}{
		{CPUCores, "", 4},
		{Load1, "", 1.23},
		{MemUsed, "", 75},
		{MemAvail, "", 2 << 30},
		{DiskUsed, "/", 86.46},
		{DiskInodes, "/", 12.5},
		{DiskFree, "/data", 100 << 30},
		{Procs, "", 212},
		{Uptime, "", 1000},
	} {
		if got := get(t, s, c.name, c.tag); got != c.want {
			t.Errorf("%s{%s} = %v, want %v", c.name, c.tag, got, c.want)
		}
	}
	if _, ok := s.Get(DiskInodes, "/data"); ok {
		t.Error("inodes reported for a filesystem without an inode limit")
	}
}

func TestBuildRates(t *testing.T) {
	prev := reading(0, 1000, cpuTimes{total: 400, idle: 300, iowait: 10, steal: 2}, 1_000_000, 500_000)
	// 30 s later, 4 cores → 120 CPU-seconds: 60 idle, 12 iowait, 6 steal, 42 busy.
	cur := reading(30, 1030, cpuTimes{total: 520, idle: 360, iowait: 22, steal: 8}, 4_000_000, 800_000)
	s := build(&prev, cur)

	for _, c := range []struct {
		name, tag string
		want      float64
	}{
		{CPUUsage, "", 40}, // (120 - 60 - 12) / 120
		{CPUIOWait, "", 10},
		{CPUSteal, "", 5},
		{NetRx, "eth0", 100_000},
		{NetTx, "eth0", 10_000},
	} {
		if got := get(t, s, c.name, c.tag); got != c.want {
			t.Errorf("%s{%s} = %v, want %v", c.name, c.tag, got, c.want)
		}
	}
}

func TestBuildNoRates(t *testing.T) {
	prev := reading(0, 1000, cpuTimes{total: 400, idle: 300}, 1_000_000, 500_000)
	tests := map[string]raw{
		"reboot (uptime went down)": reading(30, 25, cpuTimes{total: 10, idle: 8}, 2000, 1000),
		"counter went backwards":    reading(30, 1030, cpuTimes{total: 520, idle: 360}, 10, 600_000),
		"same timestamp":            reading(0, 1000, cpuTimes{total: 400, idle: 300}, 1_000_000, 500_000),
	}
	for name, cur := range tests {
		t.Run(name, func(t *testing.T) {
			s := build(&prev, cur)
			if name == "counter went backwards" {
				get(t, s, CPUUsage, "") // CPU is fine, only the interface reset
				absent(t, s, NetRx, NetTx)
				return
			}
			absent(t, s, CPUUsage, NetRx, NetTx)
			get(t, s, MemUsed, "") // gauges are still reported
		})
	}

	t.Run("new interface", func(t *testing.T) {
		cur := reading(30, 1030, cpuTimes{total: 520, idle: 360}, 2_000_000, 600_000)
		cur.net["wg0"] = netCount{rx: 5, tx: 5}
		s := build(&prev, cur)
		get(t, s, NetRx, "eth0")
		if _, ok := s.Get(NetRx, "wg0"); ok {
			t.Error("rate for an interface without a baseline")
		}
	})
}

func TestBuildMissingReaders(t *testing.T) {
	s := build(nil, raw{time: t0})
	if len(s.Metrics) != 0 || s.Metrics == nil {
		t.Errorf("metrics = %#v, want empty non-nil", s.Metrics)
	}
	s = build(nil, raw{time: t0, mem: &memStat{total: 0}, swap: &memStat{total: 2 << 30, available: 1 << 30}})
	absent(t, s, MemUsed)
	if got := get(t, s, SwapUsed, ""); got != 50 {
		t.Errorf("swap = %v", got)
	}
}

func TestCollectorAdvancesBaseline(t *testing.T) {
	readings := []raw{
		reading(0, 1000, cpuTimes{total: 400, idle: 300}, 0, 0),
		reading(30, 1030, cpuTimes{total: 520, idle: 360}, 3000, 3000),
		reading(60, 1060, cpuTimes{total: 640, idle: 480}, 6000, 3000),
	}
	i := 0
	c := &Collector{read: func(context.Context) (raw, []string) { r := readings[i]; i++; return r, nil }}
	want := []struct {
		hasCPU bool
		cpu    float64
	}{{false, 0}, {true, 50}, {true, 0}}
	for n, w := range want {
		s, err := c.Sample(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		v, ok := s.Get(CPUUsage, "")
		if ok != w.hasCPU || v != w.cpu {
			t.Errorf("sample %d: cpu %v (present %v), want %v (present %v)", n, v, ok, w.cpu, w.hasCPU)
		}
	}
}

func TestLiveSmoke(t *testing.T) {
	if testing.Short() {
		t.Skip("live system")
	}
	c := New()
	ctx := context.Background()
	first, err := c.Sample(ctx)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond) // macOS refreshes aggregate CPU times about once a second; Linux every tick
	second, err := c.Sample(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := first.Get(CPUUsage, ""); ok {
		t.Error("first sample has a CPU rate")
	}
	for _, name := range []string{CPUUsage, CPUCores, Load1, MemUsed, Uptime} {
		if _, ok := second.Get(name, ""); !ok {
			t.Errorf("%s missing; warnings %q", name, second.Warnings)
		}
	}
	if _, ok := second.Get(DiskUsed, "/"); !ok {
		t.Errorf("disk / missing; warnings %q", second.Warnings)
	}
	t.Logf("%d metrics, warnings %q", len(second.Metrics), second.Warnings)
}
