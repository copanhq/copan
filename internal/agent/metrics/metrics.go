// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package metrics samples resource usage every 30 seconds: CPU, load,
// memory, disks, network, processes. Rates (CPU %, bytes/s) come from the
// difference to the previous sample, so the first sample has none.
package metrics

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	gohost "github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	gonet "github.com/shirou/gopsutil/v4/net"

	"github.com/copanhq/copan/internal/agent/collect"
)

const interval = 30 * time.Second

// Metric names. Tag carries the mount point (disk.*) or interface (net.*).
const (
	CPUUsage   = "cpu.usage_pct"  // busy time, excluding idle and iowait
	CPUIOWait  = "cpu.iowait_pct" // waiting on disk
	CPUSteal   = "cpu.steal_pct"  // taken by the hypervisor: noisy VPS neighbours
	CPUCores   = "cpu.cores"      // logical CPUs; the "load > cores×2" rule compares against this
	Load1      = "load.1"
	Load5      = "load.5"
	Load15     = "load.15"
	MemUsed    = "mem.used_pct" // (total - available) / total: page cache is not "used"
	MemAvail   = "mem.available_bytes"
	SwapUsed   = "swap.used_pct" // only when swap exists
	DiskUsed   = "disk.used_pct" // like df: used / (used + available to non-root)
	DiskInodes = "disk.inodes_used_pct"
	DiskFree   = "disk.free_bytes"
	NetRx      = "net.rx_bytes_per_s"
	NetTx      = "net.tx_bytes_per_s"
	Procs      = "procs.total"
	Uptime     = "uptime.seconds"
)

type Sample struct {
	Time     time.Time `json:"time"`
	Metrics  []Metric  `json:"metrics"`
	Warnings []string  `json:"warnings,omitempty"`
}

type Metric struct {
	Name  string  `json:"name"`
	Tag   string  `json:"tag,omitempty"`
	Value float64 `json:"value"`
}

// Get returns the value of a metric, for tests and the CLI.
func (s Sample) Get(name, tag string) (float64, bool) {
	for _, m := range s.Metrics {
		if m.Name == name && m.Tag == tag {
			return m.Value, true
		}
	}
	return 0, false
}

// raw is one reading of the system. Pointer fields are nil when the reading failed.
type raw struct {
	time   time.Time
	uptime uint64
	cpu    *cpuTimes
	cores  int
	load   *load.AvgStat
	mem    *memStat
	swap   *memStat
	disks  []diskStat
	net    map[string]netCount
	procs  int
}

type cpuTimes struct{ total, idle, iowait, steal float64 } // seconds since boot, all CPUs
type memStat struct{ total, available uint64 }
type diskStat struct {
	mount              string
	usedPct, inodesPct float64
	inodesTotal, free  uint64
}
type netCount struct{ rx, tx uint64 }

type Collector struct {
	read func(ctx context.Context) (raw, []string)
	prev *raw
}

func New() *Collector { return &Collector{read: readLive} }

var _ collect.Collector = (*Collector)(nil)

func (c *Collector) Name() string            { return "metrics" }
func (c *Collector) Interval() time.Duration { return interval }

func (c *Collector) Collect(ctx context.Context) (any, error) { return c.Sample(ctx) }

// Sample reads the system once. It is not safe for concurrent use: each
// call advances the baseline for rate metrics.
func (c *Collector) Sample(ctx context.Context) (Sample, error) {
	cur, warns := c.read(ctx)
	if err := ctx.Err(); err != nil {
		return Sample{}, err
	}
	s := build(c.prev, cur)
	s.Warnings = warns
	c.prev = &cur
	return s, nil
}

// build turns a reading (and the previous one, for rates) into metrics.
// Rates are skipped on the first sample, after a reboot (uptime went down)
// and when a counter went backwards (interface reset, 32-bit wrap).
func build(prev *raw, cur raw) Sample {
	var ms []Metric // nil until the first add; never returned nil
	add := func(name, tag string, v float64) {
		if !math.IsNaN(v) && !math.IsInf(v, 0) {
			ms = append(ms, Metric{Name: name, Tag: tag, Value: v})
		}
	}

	rates := prev != nil && cur.uptime >= prev.uptime && cur.time.After(prev.time)
	dt := 0.0
	if rates {
		dt = cur.time.Sub(prev.time).Seconds()
	}

	if rates && prev.cpu != nil && cur.cpu != nil {
		dTotal := cur.cpu.total - prev.cpu.total
		dIdle := cur.cpu.idle - prev.cpu.idle
		dWait := cur.cpu.iowait - prev.cpu.iowait
		dSteal := cur.cpu.steal - prev.cpu.steal
		if dTotal > 0 && dIdle >= 0 && dWait >= 0 && dSteal >= 0 {
			add(CPUUsage, "", pct(dTotal-dIdle-dWait, dTotal))
			add(CPUIOWait, "", pct(dWait, dTotal))
			add(CPUSteal, "", pct(dSteal, dTotal))
		}
	}
	if cur.cores > 0 {
		add(CPUCores, "", float64(cur.cores))
	}
	if cur.load != nil {
		add(Load1, "", round2(cur.load.Load1))
		add(Load5, "", round2(cur.load.Load5))
		add(Load15, "", round2(cur.load.Load15))
	}
	if cur.mem != nil && cur.mem.total > 0 {
		add(MemUsed, "", pct(float64(cur.mem.total-min(cur.mem.available, cur.mem.total)), float64(cur.mem.total)))
		add(MemAvail, "", float64(cur.mem.available))
	}
	if cur.swap != nil && cur.swap.total > 0 {
		add(SwapUsed, "", pct(float64(cur.swap.total-min(cur.swap.available, cur.swap.total)), float64(cur.swap.total)))
	}

	for _, d := range cur.disks {
		add(DiskUsed, d.mount, round2(d.usedPct))
		if d.inodesTotal > 0 { // btrfs, zfs report no inode limit
			add(DiskInodes, d.mount, round2(d.inodesPct))
		}
		add(DiskFree, d.mount, float64(d.free))
	}

	ifaces := make([]string, 0, len(cur.net))
	for name := range cur.net {
		ifaces = append(ifaces, name)
	}
	slices.Sort(ifaces)
	for _, name := range ifaces {
		c := cur.net[name]
		p, ok := prev.netCount(name)
		if !rates || !ok || c.rx < p.rx || c.tx < p.tx {
			continue
		}
		add(NetRx, name, math.Round(float64(c.rx-p.rx)/dt))
		add(NetTx, name, math.Round(float64(c.tx-p.tx)/dt))
	}

	if cur.procs > 0 {
		add(Procs, "", float64(cur.procs))
	}
	if cur.uptime > 0 {
		add(Uptime, "", float64(cur.uptime))
	}
	if ms == nil {
		ms = []Metric{}
	}
	return Sample{Time: cur.time, Metrics: ms}
}

func (r *raw) netCount(name string) (netCount, bool) {
	if r == nil {
		return netCount{}, false
	}
	c, ok := r.net[name]
	return c, ok
}

func pct(part, total float64) float64 {
	if total <= 0 {
		return math.NaN()
	}
	return round2(math.Max(0, math.Min(100, part/total*100)))
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

// readLive reads the running system. Each failed reader becomes a warning.
func readLive(ctx context.Context) (raw, []string) {
	r := raw{time: time.Now().UTC()}
	var warns []string
	warn := func(what string, err error) { warns = append(warns, fmt.Sprintf("%s: %v", what, err)) }

	if t, err := cpu.TimesWithContext(ctx, false); err != nil || len(t) == 0 {
		warn("cpu times", cmp.Or(err, fmt.Errorf("no data")))
	} else {
		x := t[0]
		// Guest time is already included in user on Linux, so it is not added again.
		r.cpu = &cpuTimes{
			total:  x.User + x.Nice + x.System + x.Idle + x.Iowait + x.Irq + x.Softirq + x.Steal,
			idle:   x.Idle,
			iowait: x.Iowait,
			steal:  x.Steal,
		}
	}
	if n, err := cpu.CountsWithContext(ctx, true); err == nil {
		r.cores = n
	}
	if l, err := load.AvgWithContext(ctx); err != nil {
		warn("load", err)
	} else {
		r.load = l
	}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err != nil {
		warn("memory", err)
	} else {
		r.mem = &memStat{total: vm.Total, available: vm.Available}
	}
	if sw, err := mem.SwapMemoryWithContext(ctx); err == nil {
		r.swap = &memStat{total: sw.Total, available: sw.Free}
	}

	parts, err := disk.PartitionsWithContext(ctx, false)
	if err != nil {
		warn("mounts", err)
	}
	ps := make([]collect.Partition, len(parts))
	for i, p := range parts {
		ps[i] = collect.Partition{Device: p.Device, Mountpoint: p.Mountpoint, Fstype: p.Fstype}
	}
	for _, p := range collect.KeepMounts(ps) {
		u, err := disk.UsageWithContext(ctx, p.Mountpoint)
		if err != nil {
			warn("disk "+p.Mountpoint, err)
			continue
		}
		r.disks = append(r.disks, diskStat{
			mount: p.Mountpoint, usedPct: u.UsedPercent, inodesPct: u.InodesUsedPercent,
			inodesTotal: u.InodesTotal, free: u.Free,
		})
	}

	if ios, err := gonet.IOCountersWithContext(ctx, true); err != nil {
		warn("network", err)
	} else {
		r.net = map[string]netCount{}
		for _, io := range ios {
			if !collect.SkipInterface(io.Name) {
				r.net[io.Name] = netCount{rx: io.BytesRecv, tx: io.BytesSent}
			}
		}
	}

	if m, err := load.MiscWithContext(ctx); err == nil {
		r.procs = m.ProcsTotal
	}
	if up, err := gohost.UptimeWithContext(ctx); err == nil {
		r.uptime = up
	}
	return r, warns
}
