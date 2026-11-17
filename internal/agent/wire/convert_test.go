// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package wire

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/internal/agent/apphealth"
	"github.com/copanhq/copan/internal/agent/authlog"
	"github.com/copanhq/copan/internal/agent/config"
	"github.com/copanhq/copan/internal/agent/discover"
	"github.com/copanhq/copan/internal/agent/host"
	"github.com/copanhq/copan/internal/agent/lockfile"
	"github.com/copanhq/copan/internal/agent/metrics"
	"github.com/copanhq/copan/internal/agent/nginx"
	"github.com/copanhq/copan/internal/agent/nginxlog"
)

var boot = time.Date(2026, 9, 11, 11, 43, 27, 0, time.UTC)

// fullHost and fullSite set every field, so the completeness checks below
// can tell a forgotten mapping from an empty value.
func fullHost() host.Host {
	return host.Host{
		Hostname:       "web-01",
		MachineID:      "3f6b1c2e9a8d4e7f8b0c1d2e3f4a5b6c",
		OS:             host.OS{ID: "ubuntu", VersionID: "22.04", PrettyName: "Ubuntu 22.04.5 LTS", Codename: "jammy"},
		Kernel:         "5.15.0-126-generic",
		Arch:           "x86_64",
		Virtualization: "kvm",
		BootTime:       boot,
		Timezone:       "Asia/Ashgabat",
		CPU:            host.CPU{Model: "AMD EPYC 7763", Cores: 4, Threads: 8},
		MemTotal:       16 << 30,
		SwapTotal:      2 << 30,
		Addrs:          []string{"203.0.113.10", "2001:db8::10"},
		Mounts:         []host.Mount{{Path: "/", Device: "/dev/vda1", FSType: "ext4", Total: 160 << 30}},
		Services:       []host.Service{{Unit: "gunicorn-portal.service", Active: "activating", Sub: "auto-restart", Restarts: 17}},
		RebootRequired: true,
		RebootPackages: []string{"linux-base"},
		Nginx: &host.Nginx{Product: "nginx", Version: "1.24.0", ModSecurity: true,
			TLS: host.TLSLibrary{Name: "openssl", Version: "1.1.1k", BuiltVersion: "1.1.1f", Package: "openssl-libs 1.1.1k-12.el8_9"}},
		OpenSSL:  &host.TLSLibrary{Name: "openssl", Version: "3.0.13", BuiltVersion: "3.0.2", Package: "libssl3t64 3.0.13-0ubuntu3.6"},
		Fail2ban: &host.Fail2ban{Version: "1.0.2", Active: "active", UnitFileState: "enabled", Jails: []string{"nginx-http-auth", "sshd"}},
		Warnings: []string{"systemctl show: slow"},
	}
}

func fullSite() discover.Site {
	return discover.Site{
		Domains:          []string{"market.example.com"},
		Patterns:         []string{"*.market.example.com"},
		Path:             "/var/www/market-backend",
		Stack:            config.StackLaravel,
		Runtime:          map[string]string{"php": "8.4"},
		Backends:         []discover.Backend{{Kind: "fastcgi", Addr: "unix:/var/run/php/php8.4-fpm.sock"}},
		HealthURL:        "http://127.0.0.1/_health",
		Source:           discover.SourceNginxConfig,
		FrameworkVersion: "12.36.1",
		LockHash:         "sha256:abc",
		LockFiles:        []string{"/var/www/market-backend/composer.lock"},
		Packages: []lockfile.Package{{
			Ecosystem: lockfile.Composer, Name: "laravel/framework", Version: "12.36.1",
			PURL: "pkg:composer/laravel/framework@12.36.1", Direct: true, Dev: true,
		}},
		NginxFiles:  []string{"/etc/nginx/sites-enabled/market.example.com.conf"},
		ModSecurity: &discover.ModSecurity{Mode: discover.WafDetectionOnly, CRS: true, Exceptions: []string{"location /api/: off"}},
		AccessLogs:  []nginx.AccessLog{{Path: "/var/log/nginx/market.access.log", Format: nginx.LogFormat{Name: "main", Escape: "json", Format: `{"s":"$status"}`}}},
		ErrorLogs:   []nginx.ErrorLog{{Path: "/var/log/nginx/market.error.log", Level: "warn"}},
		Warnings:    []string{"something odd"},
	}
}

// requireAllSet fails for every proto field that is unset in m, recursively.
// A new proto field that the converter doesn't fill fails here.
func requireAllSet(t *testing.T, path string, m protoreflect.Message) {
	t.Helper()
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		fd := fields.Get(i)
		name := path + "." + string(fd.Name())
		if !m.Has(fd) {
			t.Errorf("%s is not set by the converter", name)
			continue
		}
		switch {
		case fd.IsList() && fd.Message() != nil:
			l := m.Get(fd).List()
			for j := range l.Len() {
				requireAllSet(t, name, l.Get(j).Message())
			}
		case fd.Message() != nil && !fd.IsMap() && fd.Message().FullName() != "google.protobuf.Timestamp":
			requireAllSet(t, name, m.Get(fd).Message())
		}
	}
}

// requireNoZero guards the other direction: the Go fixture itself must set
// every field, or requireAllSet would pass vacuously after a Go field is added.
func requireNoZero(t *testing.T, path string, v reflect.Value) {
	t.Helper()
	for i := range v.NumField() {
		f, sf := v.Field(i), v.Type().Field(i)
		if !sf.IsExported() {
			continue
		}
		name := path + "." + sf.Name
		if f.IsZero() {
			t.Errorf("test fixture leaves %s empty; set it so the mapping is checked", name)
			continue
		}
		switch f.Kind() {
		case reflect.Struct:
			if f.Type() != reflect.TypeFor[time.Time]() {
				requireNoZero(t, name, f)
			}
		case reflect.Slice:
			if f.Index(0).Kind() == reflect.Struct {
				requireNoZero(t, name, f.Index(0))
			}
		}
	}
}

func TestHostComplete(t *testing.T) {
	h := fullHost()
	requireNoZero(t, "host.Host", reflect.ValueOf(h))
	p := Host(h)
	requireAllSet(t, "Host", p.ProtoReflect())

	if p.GetCpu().GetThreads() != 8 || p.GetServices()[0].GetRestarts() != 17 || p.GetMounts()[0].GetFstype() != "ext4" {
		t.Errorf("values: %v", p)
	}
	if !p.GetBootTime().AsTime().Equal(boot) {
		t.Errorf("boot_time = %v", p.GetBootTime().AsTime())
	}
}

func TestSiteComplete(t *testing.T) {
	s := fullSite()
	requireNoZero(t, "discover.Site", reflect.ValueOf(s))
	inv := Inventory(discover.Result{Sites: []discover.Site{s}, Warnings: []string{"nginx: x"}})
	requireAllSet(t, "Inventory", inv.ProtoReflect())

	p := inv.GetSites()[0]
	if p.GetStack() != agentv1.Stack_STACK_LARAVEL || p.GetSource() != agentv1.Source_SOURCE_NGINX_CONFIG ||
		p.GetBackends()[0].GetKind() != agentv1.BackendKind_BACKEND_KIND_FASTCGI ||
		p.GetPackages()[0].GetEcosystem() != agentv1.Ecosystem_ECOSYSTEM_COMPOSER ||
		p.GetPackages()[0].GetPurl() != "pkg:composer/laravel/framework@12.36.1" || p.GetRuntime()["php"] != "8.4" {
		t.Errorf("values: %v", p)
	}
}

func TestMetricsComplete(t *testing.T) {
	s := metrics.Sample{
		Time:     boot,
		Metrics:  []metrics.Metric{{Name: metrics.DiskUsed, Tag: "/", Value: 86.46}},
		Warnings: []string{"network: x"},
	}
	requireNoZero(t, "metrics.Sample", reflect.ValueOf(s))
	p := Metrics(s)
	requireAllSet(t, "MetricsSample", p.ProtoReflect())
	if m := p.GetMetrics()[0]; m.GetName() != "disk.used_pct" || m.GetTag() != "/" || m.GetValue() != 86.46 {
		t.Errorf("metric = %v", m)
	}
}

func TestEmptyValues(t *testing.T) {
	p := Host(host.Host{})
	if p.GetBootTime() != nil {
		t.Errorf("zero boot time must be unset, got %v", p.GetBootTime().AsTime()) // not 1970-01-01
	}
	if u32(-1) != 0 || u32(1<<40) != 1<<32-1 {
		t.Error("u32 must clamp")
	}
	if got := Metrics(metrics.Sample{}); len(got.GetMetrics()) != 0 {
		t.Errorf("empty sample = %v", got)
	}
}

// TestEnumsCoverGoValues: every value the agent produces has a wire value.
// Adding e.g. a "rails" stack in Go without a proto enum value fails here.
func TestEnumsCoverGoValues(t *testing.T) {
	for _, s := range []config.Stack{discover.StackUnknown, config.StackLaravel, config.StackDjango, config.StackNextJS} {
		if Stack(s) == agentv1.Stack_STACK_UNSPECIFIED {
			t.Errorf("stack %q has no wire value", s)
		}
	}
	for _, s := range []string{discover.SourceNginx, discover.SourceConfig, discover.SourceNginxConfig} {
		if Source(s) == agentv1.Source_SOURCE_UNSPECIFIED {
			t.Errorf("source %q has no wire value", s)
		}
	}
	for _, e := range []lockfile.Ecosystem{lockfile.Composer, lockfile.NPM, lockfile.PyPI} {
		if Ecosystem(e) == agentv1.Ecosystem_ECOSYSTEM_UNSPECIFIED {
			t.Errorf("ecosystem %q has no wire value", e)
		}
	}
	for _, m := range []string{discover.WafOff, discover.WafDetectionOnly, discover.WafOn} {
		if WafMode(m) == agentv1.WafMode_WAF_MODE_UNSPECIFIED {
			t.Errorf("waf mode %q has no wire value", m)
		}
	}
	if Stack("") != agentv1.Stack_STACK_UNSPECIFIED || Stack("rails") != agentv1.Stack_STACK_UNSPECIFIED {
		t.Error("unmapped stacks must be UNSPECIFIED")
	}
}

// TestBackendKindsFromFixtures: backend kinds come from nginx directive names,
// so check every kind discovery really produces.
func TestFixtureInventories(t *testing.T) {
	confs, _ := filepath.Glob("../testdata/web-*/etc/nginx/nginx.conf")
	if len(confs) == 0 {
		t.Fatal("no fixtures")
	}
	kinds := map[string]bool{}
	for _, c := range confs {
		hostDir := filepath.Clean(filepath.Join(c, "../../.."))
		root, err := os.OpenRoot(hostDir)
		if err != nil {
			t.Fatal(err)
		}
		res, err := discover.Discover(root.FS(), discover.Options{Packages: true})
		root.Close()
		if err != nil {
			t.Fatal(err)
		}

		inv := Inventory(res)
		b, err := proto.Marshal(inv)
		if err != nil {
			t.Fatal(err)
		}
		var back agentv1.Inventory
		if err := proto.Unmarshal(b, &back); err != nil || !proto.Equal(inv, &back) {
			t.Fatalf("%s: round trip failed: %v", hostDir, err)
		}

		for i, s := range res.Sites {
			ps := back.GetSites()[i]
			if Stack(s.Stack) == agentv1.Stack_STACK_UNSPECIFIED || ps.GetSource() == agentv1.Source_SOURCE_UNSPECIFIED {
				t.Errorf("%s %v: stack %q / source %q unmapped", hostDir, s.Domains, s.Stack, s.Source)
			}
			if len(ps.GetPackages()) != len(s.Packages) || ps.GetLockHash() != s.LockHash {
				t.Errorf("%s %v: packages %d→%d", hostDir, s.Domains, len(s.Packages), len(ps.GetPackages()))
			}
			for j, be := range s.Backends {
				kinds[be.Kind] = true
				if ps.GetBackends()[j].GetKind() == agentv1.BackendKind_BACKEND_KIND_UNSPECIFIED {
					t.Errorf("backend kind %q unmapped", be.Kind)
				}
			}
			for _, p := range ps.GetPackages() {
				if p.GetEcosystem() == agentv1.Ecosystem_ECOSYSTEM_UNSPECIFIED {
					t.Errorf("package %s: ecosystem unmapped", p.GetPurl())
				}
			}
		}
		t.Logf("%s: %d sites, %d bytes on the wire", filepath.Base(hostDir), len(res.Sites), len(b))
	}
	for _, k := range []string{"fastcgi", "proxy", "uwsgi"} {
		if !kinds[k] {
			t.Errorf("fixtures produced no %q backend; the mapping for it is untested", k)
		}
	}
}

func TestEnvelope(t *testing.T) {
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

	m, err := Envelope(metrics.Sample{Time: now.Add(-2 * time.Second)}, now)
	if err != nil {
		t.Fatal(err)
	}
	if m.GetMetrics() == nil || !m.GetCollectedAt().AsTime().Equal(now.Add(-2*time.Second)) {
		t.Errorf("metrics envelope = %v (collected_at must be the sample time)", m)
	}

	h, _ := Envelope(fullHost(), now)
	i, _ := Envelope(discover.Result{}, now)
	if h.GetHost() == nil || i.GetInventory() == nil || !h.GetCollectedAt().AsTime().Equal(now) {
		t.Errorf("host=%v inventory=%v", h, i)
	}

	ids := []string{m.GetId(), h.GetId(), i.GetId()}
	for _, id := range ids {
		if _, err := ulid.ParseStrict(id); err != nil {
			t.Errorf("id %q: %v", id, err)
		}
	}
	seen := map[string]bool{}
	for _, id := range ids {
		seen[id] = true
	}
	if len(seen) != len(ids) {
		t.Errorf("ids not unique: %v", ids)
	}

	if _, err := Envelope(struct{}{}, now); err == nil || !strings.Contains(err.Error(), "unsupported payload struct {}") {
		t.Errorf("err = %v", err)
	}
}

func TestAppHealth(t *testing.T) {
	jobs, last := int64(3), time.Date(2026, 11, 12, 10, 41, 0, 0, time.UTC)
	env, err := Envelope(apphealth.Sample{Sites: []apphealth.Result{
		{Path: "/var/www/shop", Domain: "shop.example.com", URL: "http://127.0.0.1/h", Status: apphealth.Warn, HTTPStatus: 200,
			Latency: 42 * time.Millisecond, FailedJobs: &jobs, SchedulerLastRunAt: &last, Debug: true, Environment: "production",
			Checks: []apphealth.Check{{Name: "queue", Status: apphealth.Warn, Message: "slow", Duration: 7 * time.Millisecond}}},
		{Domain: "next.example.com", Status: apphealth.Unreachable, Error: "connection refused"},
	}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s := env.GetAppHealth().GetSites()
	if len(s) != 2 {
		t.Fatalf("sites = %d", len(s))
	}
	a, b := s[0], s[1]
	if a.GetStatus() != agentv1.HealthStatus_HEALTH_STATUS_WARN || a.GetLatencyMs() != 42 || a.GetFailedJobs() != 3 || a.QueueSize != nil ||
		!a.GetSchedulerLastRunAt().AsTime().Equal(last) || !a.GetDebug() || a.GetChecks()[0].GetDurationMs() != 7 ||
		a.GetChecks()[0].GetStatus() != agentv1.HealthStatus_HEALTH_STATUS_WARN {
		t.Errorf("first = %v (an absent queue_size must stay absent)", a)
	}
	if b.GetStatus() != agentv1.HealthStatus_HEALTH_STATUS_UNREACHABLE || b.GetError() != "connection refused" || b.GetSchedulerLastRunAt() != nil {
		t.Errorf("second = %v", b)
	}
}

func TestNginxLogsComplete(t *testing.T) {
	min := time.Date(2026, 11, 17, 10, 41, 0, 0, time.UTC)
	rt, ut := 1520.5, 1500.0
	s := nginxlog.Sample{
		Traffic: []nginxlog.Traffic{{
			VHost: "shop.example.com", Minute: min, Requests: 10, S2xx: 6, S3xx: 1, S4xx: 2, S5xx: 1, Bytes: 4096,
			RequestTime:  &nginxlog.Latency{Count: 10, P50: 12, P95: 80, P99: 1500},
			UpstreamTime: &nginxlog.Latency{Count: 4, P50: 10, P95: 70, P99: 1490},
		}},
		// One line with every field, access and error ones: the mapping is what's checked.
		Files: []nginxlog.File{{Path: "/var/log/nginx/error.log", Kind: "error", Lines: []nginxlog.Line{{
			ID: 42, Time: min, Text: "raw", VHost: "shop.example.com",
			RemoteAddr: "203.0.113.7", Method: "POST", URI: "/checkout?x=1", Status: 502, Bytes: 10, HasBytes: true,
			RequestMS: &rt, UpstreamMS: &ut, Level: "crit", Message: "connect() failed",
		}}}},
	}
	requireNoZero(t, "nginxlog.Sample", reflect.ValueOf(s))
	env, err := Envelope(s, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p := env.GetNginxLogs()
	requireAllSet(t, "NginxLogSample", p.ProtoReflect())
	if tr := p.GetTraffic()[0]; tr.GetStatus_5Xx() != 1 || tr.GetRequestTime().GetP99Ms() != 1500 || !tr.GetMinute().AsTime().Equal(min) {
		t.Errorf("traffic = %v", tr)
	}
	f := p.GetFiles()[0]
	if l := f.GetLines()[0]; f.GetKind() != agentv1.NginxLogKind_NGINX_LOG_KIND_ERROR || l.GetStatus() != 502 || l.GetRequestTimeMs() != rt || l.GetId() != 42 || l.GetBytes() != 10 {
		t.Errorf("file = %v", f)
	}
}

func TestAuthLogsComplete(t *testing.T) {
	at := time.Date(2026, 11, 17, 10, 41, 0, 0, time.UTC)
	// One line with every field: the mapping is what's checked.
	s := authlog.Sample{Skipped: 3, Lines: []authlog.Line{{
		ID: 42, Time: at, Ident: "sshd", PID: 812, Priority: 6, Message: "Accepted publickey for deploy from 203.0.113.7 port 1 ssh2",
		Event: &authlog.Event{Type: authlog.SSHLogin, User: "deploy", RemoteAddr: "203.0.113.7", Method: "publickey",
			Target: "root", Command: "/usr/bin/id", Detail: "ED25519 SHA256:x"},
	}}}
	requireNoZero(t, "authlog.Sample", reflect.ValueOf(s))
	env, err := Envelope(s, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p := env.GetAuthLogs()
	requireAllSet(t, "AuthLogSample", p.ProtoReflect())
	if l := p.GetLines()[0]; l.GetId() != 42 || l.GetPid() != 812 || l.GetPriority() != 6 || !l.GetTime().AsTime().Equal(at) || l.GetEvent().GetUser() != "deploy" {
		t.Errorf("line = %v", l)
	}

	// Priority 0 (emerg) is a value, -1 none.
	s.Lines[0].Priority, s.Lines[0].Event = -1, nil
	if l := AuthLogs(s).GetLines()[0]; l.Priority != nil || l.Event != nil {
		t.Errorf("no priority, no event = %v", l)
	}
	s.Lines[0].Priority = 0
	if l := AuthLogs(s).GetLines()[0]; l.Priority == nil || l.GetPriority() != 0 {
		t.Errorf("priority 0 = %v", l)
	}
}
