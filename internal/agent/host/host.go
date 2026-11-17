// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package host collects what a server is: OS, kernel, CPU, memory, disks,
// addresses and the state of the services sites depend on. It is inventory
// (collected every few hours), not time series; see package metrics for that.
//
// Identity files (/etc/os-release, /etc/hostname, ...) are read through an
// fs.FS so tests and `scan --root` can use a copied tree. Live values come
// from gopsutil and systemctl and always describe the running machine.
package host

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	gohost "github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"

	"github.com/copanhq/copan/internal/agent/collect"
)

const interval = 6 * time.Hour

type Host struct {
	Hostname       string      `json:"hostname"`
	MachineID      string      `json:"machine_id,omitempty"` // stable across hostname changes
	OS             OS          `json:"os"`
	Kernel         string      `json:"kernel,omitempty"`
	Arch           string      `json:"arch,omitempty"`
	Virtualization string      `json:"virtualization,omitempty"` // kvm, xen, lxc, docker...; "" = bare metal or unknown
	BootTime       time.Time   `json:"boot_time,omitzero"`
	Timezone       string      `json:"timezone,omitempty"`
	CPU            CPU         `json:"cpu,omitzero"`
	MemTotal       uint64      `json:"mem_total,omitempty"`
	SwapTotal      uint64      `json:"swap_total,omitempty"`
	Addrs          []string    `json:"addrs"`
	Mounts         []Mount     `json:"mounts"`
	Services       []Service   `json:"services"`
	RebootRequired bool        `json:"reboot_required"`
	RebootPackages []string    `json:"reboot_packages,omitempty"` // what asked for the reboot (Debian/Ubuntu)
	Nginx          *Nginx      `json:"nginx,omitempty"`           // nil: no nginx binary or config
	OpenSSL        *TLSLibrary `json:"openssl,omitempty"`         // nil: no openssl CLI (or not Live)
	Fail2ban       *Fail2ban   `json:"fail2ban,omitempty"`        // nil: no binary, config or unit
	Warnings       []string    `json:"warnings"`
}

type OS struct {
	ID         string `json:"id"`                 // ubuntu, debian, darwin
	VersionID  string `json:"version_id"`         // 22.04, 12
	PrettyName string `json:"pretty_name"`        // Ubuntu 22.04.5 LTS
	Codename   string `json:"codename,omitempty"` // jammy, bookworm
}

type CPU struct {
	Model   string `json:"model,omitempty"`
	Cores   int    `json:"cores,omitempty"`   // physical
	Threads int    `json:"threads,omitempty"` // logical; what load average is compared against
}

type Mount struct {
	Path   string `json:"path"`
	Device string `json:"device"`
	FSType string `json:"fstype"`
	Total  uint64 `json:"total"`
}

type Service struct {
	Unit     string `json:"unit"`     // php8.2-fpm.service
	Active   string `json:"active"`   // active | inactive | failed | activating ...
	Sub      string `json:"sub"`      // running | dead | exited | auto-restart ...
	Restarts int    `json:"restarts"` // NRestarts since the unit was last started by hand: crash loops show here
}

// DefaultServices are the units worth watching on every server: what the
// fleet's sites depend on. Matched with path.Match. agent.yaml adds to them
// (services.watch) and removes from them (services.ignore).
var DefaultServices = []string{
	"nginx.service", "apache2.service",
	"php*-fpm.service", "php-fpm.service",
	"postgresql.service", "postgresql@*.service", "mysql.service", "mariadb.service",
	"redis.service", "redis-server.service", "redis@*.service", "memcached.service",
	"supervisor.service", "cron.service", // Laravel's scheduler runs from cron
	"pm2-*.service", "gunicorn*.service", "uwsgi*.service",
	"docker.service",
	"fail2ban.service",
}

// Runner runs a command and returns its stdout. Swapped out in tests.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

type Options struct {
	// Live queries the running system (gopsutil, network, systemctl). Without
	// it only identity files are read: used for `scan --root`, where the
	// running machine is not the one being described.
	Live bool
	// Watch is added to DefaultServices; Ignore wins over both.
	Watch, Ignore []string
}

type Collector struct {
	fsys   fs.FS
	live   bool
	watch  []string
	ignore []string
	run    Runner // stdout
	runAll Runner // stdout and stderr: nginx -V prints to stderr
}

// New returns a collector reading identity files from fsys.
func New(fsys fs.FS, opts Options) *Collector {
	return &Collector{
		fsys:   fsys,
		live:   opts.Live,
		watch:  slices.Concat(DefaultServices, opts.Watch),
		ignore: slices.Clone(opts.Ignore),
		run:    execRunner,
		runAll: execCombined,
	}
}

var _ collect.Collector = (*Collector)(nil)

func (c *Collector) Name() string            { return "host" }
func (c *Collector) Interval() time.Duration { return interval }

func (c *Collector) Collect(ctx context.Context) (any, error) { return c.Host(ctx) }

// Host never fails on a partial read: missing pieces become warnings. It
// returns an error only when ctx is done.
func (c *Collector) Host(ctx context.Context) (Host, error) {
	h := Host{Addrs: []string{}, Mounts: []Mount{}, Services: []Service{}, Warnings: []string{}}
	c.readFiles(&h)
	c.readNginx(ctx, &h)
	c.readOpenSSL(ctx, &h)
	c.readSSLPackages(ctx, &h)
	c.readFail2ban(ctx, &h)
	if c.live {
		c.readSystem(ctx, &h)
		c.readServices(ctx, &h)
	}
	if err := ctx.Err(); err != nil {
		return Host{}, err
	}
	return h, nil
}

func (h *Host) warn(format string, args ...any) {
	h.Warnings = append(h.Warnings, fmt.Sprintf(format, args...))
}

// ---- files ----

func (c *Collector) readFiles(h *Host) {
	h.Hostname = c.firstLine("/etc/hostname")
	h.MachineID = cmp.Or(c.firstLine("/etc/machine-id"), c.firstLine("/var/lib/dbus/machine-id"))

	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if data, err := fs.ReadFile(c.fsys, toFS(p)); err == nil {
			h.OS = parseOSRelease(data)
			break
		}
	}

	h.Timezone = c.firstLine("/etc/timezone")
	if h.Timezone == "" {
		// /etc/localtime -> /usr/share/zoneinfo/Europe/Istanbul (macOS: /var/db/timezone/zoneinfo/...)
		if target, err := fs.ReadLink(c.fsys, toFS("/etc/localtime")); err == nil {
			if _, zone, ok := strings.Cut(target, "zoneinfo/"); ok {
				h.Timezone = zone
			}
		}
	}

	for _, p := range []string{"/run/reboot-required", "/var/run/reboot-required"} {
		if _, err := fs.Stat(c.fsys, toFS(p)); err == nil {
			h.RebootRequired = true
			if data, err := fs.ReadFile(c.fsys, toFS(p+".pkgs")); err == nil {
				for l := range strings.FieldsSeq(string(data)) {
					h.RebootPackages = appendUnique(h.RebootPackages, l)
				}
			}
			break
		}
	}
}

func (c *Collector) firstLine(p string) string {
	data, err := fs.ReadFile(c.fsys, toFS(p))
	if err != nil {
		return ""
	}
	line, _, _ := strings.Cut(string(data), "\n")
	return strings.TrimSpace(line)
}

// parseOSRelease reads os-release(5): KEY=value, values optionally quoted.
func parseOSRelease(data []byte) OS {
	kv := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
			v = strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\$`, `$`, "\\`", "`").Replace(v)
		}
		kv[k] = v
	}
	return OS{
		ID:         kv["ID"],
		VersionID:  kv["VERSION_ID"],
		PrettyName: cmp.Or(kv["PRETTY_NAME"], strings.TrimSpace(kv["NAME"]+" "+kv["VERSION"])),
		Codename:   cmp.Or(kv["VERSION_CODENAME"], kv["UBUNTU_CODENAME"]),
	}
}

// ---- live system ----

func (c *Collector) readSystem(ctx context.Context, h *Host) {
	if info, err := gohost.InfoWithContext(ctx); err != nil {
		h.warn("host info: %v", err)
	} else {
		h.Hostname = cmp.Or(h.Hostname, info.Hostname)
		h.MachineID = cmp.Or(h.MachineID, info.HostID)
		if h.OS.ID == "" { // no os-release: macOS, or a stripped container
			h.OS = OS{ID: info.Platform, VersionID: info.PlatformVersion, PrettyName: strings.TrimSpace(info.Platform + " " + info.PlatformVersion)}
		}
		h.Kernel, h.Arch = info.KernelVersion, info.KernelArch
		if info.VirtualizationRole == "guest" {
			h.Virtualization = info.VirtualizationSystem
		}
		if info.BootTime > 0 {
			h.BootTime = time.Unix(int64(info.BootTime), 0).UTC()
		}
	}

	if infos, err := cpu.InfoWithContext(ctx); err != nil {
		h.warn("cpu info: %v", err)
	} else if len(infos) > 0 {
		h.CPU.Model = strings.TrimSpace(infos[0].ModelName)
	}
	if n, err := cpu.CountsWithContext(ctx, false); err == nil {
		h.CPU.Cores = n
	}
	if n, err := cpu.CountsWithContext(ctx, true); err == nil {
		h.CPU.Threads = n
	}

	if vm, err := mem.VirtualMemoryWithContext(ctx); err != nil {
		h.warn("memory: %v", err)
	} else {
		h.MemTotal = vm.Total
	}
	if sw, err := mem.SwapMemoryWithContext(ctx); err == nil {
		h.SwapTotal = sw.Total
	}

	addrs, err := hostAddrs()
	if err != nil {
		h.warn("addresses: %v", err)
	}
	h.Addrs = addrs

	parts, err := disk.PartitionsWithContext(ctx, false)
	if err != nil {
		h.warn("mounts: %v", err)
	}
	for _, p := range collect.KeepMounts(partitions(parts)) {
		u, err := disk.UsageWithContext(ctx, p.Mountpoint)
		if err != nil {
			h.warn("mount %s: %v", p.Mountpoint, err)
			continue
		}
		h.Mounts = append(h.Mounts, Mount{Path: p.Mountpoint, Device: p.Device, FSType: p.Fstype, Total: u.Total})
	}
}

func partitions(ps []disk.PartitionStat) []collect.Partition {
	out := make([]collect.Partition, len(ps))
	for i, p := range ps {
		out[i] = collect.Partition{Device: p.Device, Mountpoint: p.Mountpoint, Fstype: p.Fstype}
	}
	return out
}

// hostAddrs lists global unicast addresses of up, non-virtual interfaces.
func hostAddrs() ([]string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return []string{}, err
	}
	out := []string{}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || collect.SkipInterface(ifc.Name) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || !ipn.IP.IsGlobalUnicast() {
				continue // skips loopback, link-local fe80::/169.254
			}
			out = appendUnique(out, ipn.IP.String())
		}
	}
	return out, nil
}

// ---- services ----

func (c *Collector) readServices(ctx context.Context, h *Host) {
	out, err := c.run(ctx, "systemctl", "list-units", "--type=service", "--all", "--plain", "--no-legend", "--no-pager")
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			h.warn("systemctl not found; services not checked")
		} else {
			h.warn("systemctl list-units: %v", err)
		}
		return
	}
	units := parseListUnits(out, c.watched)
	if len(units) == 0 {
		return
	}

	names := make([]string, len(units))
	for i, u := range units {
		names[i] = u.Unit
	}
	args := append([]string{"show", "--property=Id,ActiveState,SubState,NRestarts", "--"}, names...)
	out, err = c.run(ctx, "systemctl", args...)
	if err != nil {
		h.warn("systemctl show: %v", err)
	} else {
		props := parseShow(out)
		for i := range units {
			p, ok := props[units[i].Unit]
			if !ok {
				continue
			}
			units[i].Active = cmp.Or(p["ActiveState"], units[i].Active)
			units[i].Sub = cmp.Or(p["SubState"], units[i].Sub)
			units[i].Restarts, _ = strconv.Atoi(p["NRestarts"])
		}
	}
	h.Services = units
}

// parseListUnits reads `systemctl list-units --plain --no-legend` output
// (UNIT LOAD ACTIVE SUB DESCRIPTION) and keeps watched, installed units.
func parseListUnits(out []byte, watched func(string) bool) []Service {
	var units []Service
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(strings.TrimPrefix(strings.TrimSpace(sc.Text()), "● "))
		if len(f) < 4 || f[1] == "not-found" || !watched(f[0]) {
			continue
		}
		units = append(units, Service{Unit: f[0], Active: f[2], Sub: f[3]})
	}
	slices.SortFunc(units, func(a, b Service) int { return strings.Compare(a.Unit, b.Unit) })
	return slices.CompactFunc(units, func(a, b Service) bool { return a.Unit == b.Unit })
}

func (c *Collector) watched(unit string) bool {
	return matchAny(c.watch, unit) && !matchAny(c.ignore, unit)
}

func matchAny(patterns []string, unit string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, unit); ok {
			return true
		}
	}
	return false
}

// parseShow reads `systemctl show` output: KEY=value blocks separated by blank lines.
func parseShow(out []byte) map[string]map[string]string {
	res := map[string]map[string]string{}
	cur := map[string]string{}
	flush := func() {
		if id := cur["Id"]; id != "" {
			res[id] = cur
		}
		cur = map[string]string{}
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			cur[k] = v
		}
	}
	flush()
	return res
}

func execRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"LC_ALL=C", "SYSTEMD_COLORS=0", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	return out, nil
}

func execCombined(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if msg := firstLine(out); msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	return out, nil
}

// ---- helpers ----

func appendUnique(dst []string, vals ...string) []string {
	for _, v := range vals {
		if !slices.Contains(dst, v) {
			dst = append(dst, v)
		}
	}
	return dst
}

// toFS converts an absolute path to an fs.FS name: "/etc/hostname" → "etc/hostname".
func toFS(name string) string {
	name = strings.TrimPrefix(path.Clean(name), "/")
	if name == "" {
		return "."
	}
	return name
}
