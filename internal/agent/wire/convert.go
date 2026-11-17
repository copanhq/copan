// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package wire

import (
	"math"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/internal/agent/apphealth"
	"github.com/copanhq/copan/internal/agent/authlog"
	"github.com/copanhq/copan/internal/agent/config"
	"github.com/copanhq/copan/internal/agent/discover"
	"github.com/copanhq/copan/internal/agent/host"
	"github.com/copanhq/copan/internal/agent/lockfile"
	"github.com/copanhq/copan/internal/agent/metrics"
	"github.com/copanhq/copan/internal/agent/nginxlog"
)

// Metrics converts a resource sample. The sample time goes into
// Envelope.collected_at, not into the message.
func Metrics(s metrics.Sample) *agentv1.MetricsSample {
	out := &agentv1.MetricsSample{
		Metrics:  make([]*agentv1.Metric, len(s.Metrics)),
		Warnings: s.Warnings,
	}
	for i, m := range s.Metrics {
		out.Metrics[i] = &agentv1.Metric{Name: m.Name, Tag: m.Tag, Value: m.Value}
	}
	return out
}

func Host(h host.Host) *agentv1.Host {
	out := &agentv1.Host{
		Hostname:  h.Hostname,
		MachineId: h.MachineID,
		Os: &agentv1.OperatingSystem{
			Id:         h.OS.ID,
			VersionId:  h.OS.VersionID,
			PrettyName: h.OS.PrettyName,
			Codename:   h.OS.Codename,
		},
		Kernel:         h.Kernel,
		Arch:           h.Arch,
		Virtualization: h.Virtualization,
		BootTime:       timestamp(h.BootTime),
		Timezone:       h.Timezone,
		Cpu: &agentv1.CPU{
			Model:   h.CPU.Model,
			Cores:   u32(h.CPU.Cores),
			Threads: u32(h.CPU.Threads),
		},
		MemTotal:       h.MemTotal,
		SwapTotal:      h.SwapTotal,
		Addrs:          h.Addrs,
		Mounts:         make([]*agentv1.Mount, len(h.Mounts)),
		Services:       make([]*agentv1.Service, len(h.Services)),
		RebootRequired: h.RebootRequired,
		RebootPackages: h.RebootPackages,
		Warnings:       h.Warnings,
	}
	for i, m := range h.Mounts {
		out.Mounts[i] = &agentv1.Mount{Path: m.Path, Device: m.Device, Fstype: m.FSType, Total: m.Total}
	}
	for i, s := range h.Services {
		out.Services[i] = &agentv1.Service{Unit: s.Unit, Active: s.Active, Sub: s.Sub, Restarts: u32(s.Restarts)}
	}
	if n := h.Nginx; n != nil {
		out.Nginx = &agentv1.Nginx{Product: n.Product, Version: n.Version, Modsecurity: n.ModSecurity, Tls: tlsLibrary(n.TLS)}
	}
	if l := h.OpenSSL; l != nil {
		out.Openssl = tlsLibrary(*l)
	}
	if f := h.Fail2ban; f != nil {
		out.Fail2Ban = &agentv1.Fail2Ban{Version: f.Version, Active: f.Active, UnitFileState: f.UnitFileState, Jails: f.Jails}
	}
	return out
}

func tlsLibrary(l host.TLSLibrary) *agentv1.TlsLibrary {
	if l == (host.TLSLibrary{}) {
		return nil
	}
	return &agentv1.TlsLibrary{Name: l.Name, Version: l.Version, BuiltVersion: l.BuiltVersion, Package: l.Package}
}

func Inventory(r discover.Result) *agentv1.Inventory {
	out := &agentv1.Inventory{
		Sites:    make([]*agentv1.Site, len(r.Sites)),
		Warnings: r.Warnings,
	}
	for i, s := range r.Sites {
		out.Sites[i] = site(s)
	}
	return out
}

func site(s discover.Site) *agentv1.Site {
	out := &agentv1.Site{
		Domains:          s.Domains,
		Patterns:         s.Patterns,
		Path:             s.Path,
		Stack:            Stack(s.Stack),
		Runtime:          s.Runtime,
		Backends:         make([]*agentv1.Backend, len(s.Backends)),
		HealthUrl:        s.HealthURL,
		Source:           Source(s.Source),
		FrameworkVersion: s.FrameworkVersion,
		LockHash:         s.LockHash,
		LockFiles:        s.LockFiles,
		Packages:         make([]*agentv1.Package, len(s.Packages)),
		NginxFiles:       s.NginxFiles,
		Warnings:         s.Warnings,
	}
	for i, b := range s.Backends {
		out.Backends[i] = &agentv1.Backend{Kind: BackendKind(b.Kind), Addr: b.Addr}
	}
	for _, a := range s.AccessLogs {
		out.AccessLogs = append(out.AccessLogs, &agentv1.NginxAccessLog{Path: a.Path, Format: a.Format.Name})
	}
	for _, e := range s.ErrorLogs {
		out.ErrorLogs = append(out.ErrorLogs, &agentv1.NginxErrorLog{Path: e.Path, Level: e.Level})
	}
	if m := s.ModSecurity; m != nil {
		out.Modsecurity = &agentv1.ModSecurity{Mode: WafMode(m.Mode), Crs: m.CRS, Exceptions: m.Exceptions}
	}
	for i, p := range s.Packages {
		out.Packages[i] = &agentv1.Package{
			Ecosystem: Ecosystem(p.Ecosystem),
			Name:      p.Name,
			Version:   p.Version,
			Purl:      p.PURL,
			Direct:    p.Direct,
			Dev:       p.Dev,
		}
	}
	return out
}

// ---- enums ----
//
// The agent's own vocabulary is strings; the wire uses enums. Anything not in
// a table maps to *_UNSPECIFIED, and TestEnumsCoverGoValues fails if a known
// Go value is missing, so adding a stack without updating the proto is caught.

var stacks = map[config.Stack]agentv1.Stack{
	discover.StackUnknown: agentv1.Stack_STACK_UNKNOWN,
	config.StackLaravel:   agentv1.Stack_STACK_LARAVEL,
	config.StackDjango:    agentv1.Stack_STACK_DJANGO,
	config.StackNextJS:    agentv1.Stack_STACK_NEXTJS,
}

var sources = map[string]agentv1.Source{
	discover.SourceNginx:       agentv1.Source_SOURCE_NGINX,
	discover.SourceConfig:      agentv1.Source_SOURCE_CONFIG,
	discover.SourceNginxConfig: agentv1.Source_SOURCE_NGINX_CONFIG,
}

var backendKinds = map[string]agentv1.BackendKind{
	"fastcgi": agentv1.BackendKind_BACKEND_KIND_FASTCGI,
	"proxy":   agentv1.BackendKind_BACKEND_KIND_PROXY,
	"uwsgi":   agentv1.BackendKind_BACKEND_KIND_UWSGI,
}

var wafModes = map[string]agentv1.WafMode{
	discover.WafOff:           agentv1.WafMode_WAF_MODE_OFF,
	discover.WafDetectionOnly: agentv1.WafMode_WAF_MODE_DETECTION_ONLY,
	discover.WafOn:            agentv1.WafMode_WAF_MODE_ON,
}

var ecosystems = map[lockfile.Ecosystem]agentv1.Ecosystem{
	lockfile.Composer: agentv1.Ecosystem_ECOSYSTEM_COMPOSER,
	lockfile.NPM:      agentv1.Ecosystem_ECOSYSTEM_NPM,
	lockfile.PyPI:     agentv1.Ecosystem_ECOSYSTEM_PYPI,
}

func Stack(s config.Stack) agentv1.Stack               { return stacks[s] }
func Source(s string) agentv1.Source                   { return sources[s] }
func BackendKind(k string) agentv1.BackendKind         { return backendKinds[k] }
func Ecosystem(e lockfile.Ecosystem) agentv1.Ecosystem { return ecosystems[e] }
func WafMode(m string) agentv1.WafMode                 { return wafModes[m] }

// ---- helpers ----

// timestamp maps the zero time (not collected) to an unset field, not 1970.
func timestamp(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t)
}

func u32(n int) uint32 {
	switch {
	case n < 0:
		return 0
	case n > math.MaxUint32:
		return math.MaxUint32
	}
	return uint32(n)
}

var healthStatus = map[string]agentv1.HealthStatus{
	apphealth.OK:          agentv1.HealthStatus_HEALTH_STATUS_OK,
	apphealth.Warn:        agentv1.HealthStatus_HEALTH_STATUS_WARN,
	apphealth.Fail:        agentv1.HealthStatus_HEALTH_STATUS_FAIL,
	apphealth.Unreachable: agentv1.HealthStatus_HEALTH_STATUS_UNREACHABLE,
}

func AppHealth(s apphealth.Sample) *agentv1.AppHealthSample {
	out := &agentv1.AppHealthSample{Sites: make([]*agentv1.AppHealth, len(s.Sites))}
	for i, r := range s.Sites {
		h := &agentv1.AppHealth{
			Path: r.Path, Domain: r.Domain, Url: r.URL, Status: healthStatus[r.Status],
			HttpStatus: u32(r.HTTPStatus), LatencyMs: u32(int(r.Latency / time.Millisecond)), Error: r.Error,
			FailedJobs: r.FailedJobs, QueueSize: r.QueueSize, PendingMigrations: r.PendingMigrations,
			Debug: r.Debug, Environment: r.Environment,
		}
		if r.SchedulerLastRunAt != nil {
			h.SchedulerLastRunAt = timestamppb.New(*r.SchedulerLastRunAt)
		}
		for _, c := range r.Checks {
			h.Checks = append(h.Checks, &agentv1.HealthCheck{
				Name: c.Name, Status: healthStatus[c.Status], Message: c.Message, DurationMs: u32(int(c.Duration / time.Millisecond)),
			})
		}
		out.Sites[i] = h
	}
	return out
}

// NginxLogs converts a log collection.
func NginxLogs(s nginxlog.Sample) *agentv1.NginxLogSample {
	out := &agentv1.NginxLogSample{
		Traffic: make([]*agentv1.NginxTraffic, len(s.Traffic)),
		Files:   make([]*agentv1.NginxLogFile, len(s.Files)),
	}
	for i, t := range s.Traffic {
		out.Traffic[i] = &agentv1.NginxTraffic{
			Vhost: t.VHost, Minute: timestamppb.New(t.Minute),
			Requests: t.Requests, Status_2Xx: t.S2xx, Status_3Xx: t.S3xx, Status_4Xx: t.S4xx, Status_5Xx: t.S5xx,
			Bytes: t.Bytes, RequestTime: latency(t.RequestTime), UpstreamTime: latency(t.UpstreamTime),
		}
	}
	for i, f := range s.Files {
		kind := agentv1.NginxLogKind_NGINX_LOG_KIND_ACCESS
		if f.Kind == "error" {
			kind = agentv1.NginxLogKind_NGINX_LOG_KIND_ERROR
		}
		pf := &agentv1.NginxLogFile{Path: f.Path, Kind: kind, Lines: make([]*agentv1.NginxLogLine, len(f.Lines))}
		for j, l := range f.Lines {
			pl := &agentv1.NginxLogLine{
				Id: l.ID, Time: timestamppb.New(l.Time), Text: l.Text, Vhost: l.VHost,
				RemoteAddr: l.RemoteAddr, Method: l.Method, Uri: l.URI, Status: u32(l.Status),
				RequestTimeMs: l.RequestMS, UpstreamTimeMs: l.UpstreamMS,
				Level: l.Level, Message: l.Message,
			}
			if l.HasBytes {
				b := uint64(max(l.Bytes, 0))
				pl.Bytes = &b
			}
			pf.Lines[j] = pl
		}
		out.Files[i] = pf
	}
	return out
}

func latency(l *nginxlog.Latency) *agentv1.Latency {
	if l == nil {
		return nil
	}
	return &agentv1.Latency{Count: l.Count, P50Ms: l.P50, P95Ms: l.P95, P99Ms: l.P99}
}

func AuthLogs(s authlog.Sample) *agentv1.AuthLogSample {
	out := &agentv1.AuthLogSample{Lines: make([]*agentv1.AuthLogLine, len(s.Lines)), Skipped: u32(s.Skipped)}
	for i, l := range s.Lines {
		pl := &agentv1.AuthLogLine{Id: l.ID, Time: timestamppb.New(l.Time), Identifier: l.Ident, Pid: u32(l.PID), Message: l.Message}
		if l.Priority >= 0 {
			p := uint32(l.Priority)
			pl.Priority = &p
		}
		if e := l.Event; e != nil {
			pl.Event = &agentv1.AuthEvent{Type: e.Type, User: e.User, RemoteAddr: e.RemoteAddr, Method: e.Method,
				Target: e.Target, Command: e.Command, Detail: e.Detail}
		}
		out.Lines[i] = pl
	}
	return out
}
