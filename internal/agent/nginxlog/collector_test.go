// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package nginxlog

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/copanhq/copan/internal/agent/discover"
)

var tz = time.FixedZone("TMT", 5*3600)

// fleetConf: shop has its own JSON access log and error log; blog and docs
// share the default access log (with $host) and the default error log.
const fleetConf = `
error_log /var/log/nginx/error.log;
http {
    log_format main '$remote_addr [$time_local] "$request" $status $body_bytes_sent $host $request_time';
    log_format json escape=json '{"time":"$time_iso8601","status":$status,"req":"$request",'
                                '"rt":$request_time,"urt":"$upstream_response_time","bytes":$body_bytes_sent}';
    access_log /var/log/nginx/access.log main;
    server {
        server_name shop.example.com www.shop.example.com;
        access_log /var/log/nginx/shop.access.log json;
        error_log /var/log/nginx/shop.error.log warn;
        location / { proxy_pass http://127.0.0.1:3000; }
    }
    server { server_name blog.example.com; location / { proxy_pass http://127.0.0.1:3001; } }
    server { server_name docs.example.com; location / { proxy_pass http://127.0.0.1:3002; } }
}
`

type fleet struct {
	*logDir
	now time.Time
	c   *Collector
}

func newFleet(t *testing.T) *fleet {
	f := &fleet{logDir: newLogDir(t), now: time.Date(2026, 11, 17, 10, 0, 5, 0, tz)}
	if err := os.MkdirAll(f.abs("/etc/nginx"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.write("/etc/nginx/nginx.conf", fleetConf)
	for _, p := range []string{"shop.access.log", "shop.error.log", "access.log", "error.log"} {
		f.write("/var/log/nginx/"+p, "")
	}
	f.c = f.collector()
	return f
}

func (f *fleet) collector() *Collector {
	return &Collector{
		FS: os.DirFS(f.root), StateFile: filepath.Join(f.root, "state.json"),
		Now: func() time.Time { return f.now }, Loc: tz,
	}
}

// collect runs a collection and commits it.
func (f *fleet) collect() Sample {
	f.t.Helper()
	s := f.collectNoCommit()
	f.c.Commit()
	return s
}

func (f *fleet) collectNoCommit() Sample {
	f.t.Helper()
	v, err := f.c.Collect(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	if v == nil {
		return Sample{}
	}
	return v.(Sample)
}

func shopLine(at time.Time, status int, rt float64) string {
	return fmt.Sprintf(`{"time":"%s","status":%d,"req":"GET /p?id=1 HTTP/1.1","rt":%.3f,"urt":"%.3f","bytes":100}`+"\n",
		at.Format(time.RFC3339), status, rt, rt-0.001)
}

func mainLine(at time.Time, host string, status int) string {
	return fmt.Sprintf(`203.0.113.7 [%s] "GET / HTTP/1.1" %d 10 %s 0.002`+"\n", at.Format("02/Jan/2006:15:04:05 -0700"), status, host)
}

const (
	shop = "shop.example.com"
	blog = "blog.example.com"
	docs = "docs.example.com"
)

func traffic(s Sample, vhost string) []Traffic {
	var out []Traffic
	for _, t := range s.Traffic {
		if t.VHost == vhost {
			out = append(out, t)
		}
	}
	return out
}

func lines(s Sample, path string) []Line {
	for _, f := range s.Files {
		if f.Path == path {
			return f.Lines
		}
	}
	return nil
}

func TestCollectorMinutes(t *testing.T) {
	f := newFleet(t)
	if s := f.collect(); !s.empty() {
		t.Fatalf("empty logs: %+v", s)
	}

	m0 := time.Date(2026, 11, 17, 10, 0, 0, 0, tz)
	for i := range 10 {
		status := 200
		switch {
		case i == 7:
			status = 404
		case i >= 8:
			status = 502
		}
		f.append("/var/log/nginx/shop.access.log", shopLine(m0.Add(time.Duration(i)*time.Second), status, 0.010*float64(i+1)))
	}
	f.append("/var/log/nginx/shop.access.log", shopLine(m0.Add(time.Minute), 301, 0.001)) // next minute
	f.append("/var/log/nginx/access.log", mainLine(m0, "blog.example.com", 200)+mainLine(m0, "docs.example.com", 503)+
		mainLine(m0, "unknown.example.com", 200)+"garbage that fits no format\n")

	f.now = m0.Add(70 * time.Second) // 10:01:10: minute 10:00 ended over 10s ago, 10:01 is open
	s := f.collect()
	tr := traffic(s, shop)
	if len(tr) != 1 {
		t.Fatalf("shop traffic = %+v", s.Traffic)
	}
	got := tr[0]
	if !got.Minute.Equal(m0) || got.Requests != 10 || got.S2xx != 7 || got.S4xx != 1 || got.S5xx != 2 || got.Bytes != 1000 {
		t.Errorf("shop minute = %+v", got)
	}
	if got.RequestTime == nil || got.RequestTime.Count != 10 || got.RequestTime.P50 < 49 || got.RequestTime.P50 > 51 ||
		got.RequestTime.P99 < 99 || got.RequestTime.P99 > 101 || got.UpstreamTime == nil {
		t.Errorf("shop latency = %+v / %+v", got.RequestTime, got.UpstreamTime)
	}
	if b, d, o := traffic(s, blog), traffic(s, docs), traffic(s, ""); len(b) != 1 || b[0].S2xx != 1 || len(d) != 1 || d[0].S5xx != 1 || len(o) != 1 || o[0].Requests != 1 {
		t.Errorf("shared access log split by $host: blog %+v docs %+v other %+v", b, d, o)
	}

	// Every line is sent, parsed.
	sl := lines(s, "/var/log/nginx/shop.access.log")
	if len(sl) != 11 {
		t.Fatalf("shop lines = %d", len(sl))
	}
	l := sl[8]
	if l.VHost != shop || l.Status != 502 || l.Method != "GET" || l.URI != "/p?id=1" || l.RequestMS == nil || *l.RequestMS != 90 ||
		l.UpstreamMS == nil || l.ID == 0 || !l.Time.Equal(m0.Add(8*time.Second)) || l.Text != strings.TrimSuffix(shopLine(m0.Add(8*time.Second), 502, 0.09), "\n") {
		t.Errorf("shop line = %+v", l)
	}
	ml := lines(s, "/var/log/nginx/access.log")
	if len(ml) != 4 || ml[0].VHost != blog || ml[0].RemoteAddr != "203.0.113.7" || ml[2].VHost != "" ||
		ml[3].Status != 0 || ml[3].Text != "garbage that fits no format" || !ml[3].Time.Equal(m0) {
		t.Errorf("main lines = %+v", ml)
	}

	// A late line for the minute already sent counts in the open one.
	f.append("/var/log/nginx/shop.access.log", shopLine(m0.Add(30*time.Second), 200, 0.001))
	f.now = m0.Add(130 * time.Second)
	s = f.collect()
	if tr := traffic(s, shop); len(tr) != 1 || !tr[0].Minute.Equal(m0.Add(time.Minute)) || tr[0].Requests != 2 || tr[0].S3xx != 1 {
		t.Errorf("next minute = %+v", tr)
	}
	if s := f.collect(); !s.empty() {
		t.Errorf("nothing new: %+v", s)
	}
}

func TestCollectorReadsHistory(t *testing.T) {
	f := newFleet(t)
	m0 := time.Date(2026, 11, 17, 9, 0, 0, 0, tz)
	f.write("/var/log/nginx/shop.access.log", shopLine(m0, 200, 0.1)+shopLine(m0.Add(time.Second), 200, 0.1))
	f.c = f.collector()
	s := f.collect()
	if len(lines(s, "/var/log/nginx/shop.access.log")) != 2 || len(traffic(s, shop)) != 1 {
		t.Errorf("history = %+v", s)
	}
}

func TestCollectorUncommittedIsReread(t *testing.T) {
	f := newFleet(t)
	f.collect()
	m0 := time.Date(2026, 11, 17, 10, 0, 0, 0, tz)
	f.append("/var/log/nginx/shop.access.log", shopLine(m0, 500, 0.1))
	f.now = m0.Add(2 * time.Minute)

	first := f.collectNoCommit() // the enqueue failed
	again := f.collect()
	if len(first.Traffic) != 1 || len(again.Traffic) != 1 || first.Traffic[0].Requests != again.Traffic[0].Requests ||
		first.Files[0].Lines[0].ID != again.Files[0].Lines[0].ID {
		t.Errorf("first %+v\nagain %+v", first, again)
	}
}

func TestCollectorRestart(t *testing.T) {
	f := newFleet(t)
	f.collect()
	m0 := time.Date(2026, 11, 17, 10, 0, 0, 0, tz)
	f.append("/var/log/nginx/shop.access.log", shopLine(m0, 200, 0.1))
	f.now = m0.Add(30 * time.Second)
	if s := f.collect(); len(s.Traffic) != 0 || len(s.Files) != 1 {
		t.Fatalf("minute still open, line sent: %+v", s)
	}

	// Restart: the open minute and the offsets come back from the state file.
	f.c = f.collector()
	f.append("/var/log/nginx/shop.access.log", shopLine(m0.Add(40*time.Second), 200, 0.1))
	f.now = m0.Add(2 * time.Minute)
	s := f.collect()
	if tr := traffic(s, shop); len(tr) != 1 || tr[0].Requests != 2 {
		t.Errorf("after restart = %+v", tr)
	}
	if n := len(lines(s, "/var/log/nginx/shop.access.log")); n != 1 {
		t.Errorf("lines after restart = %d, want only the new one", n)
	}
}

func TestCollectorBacklogOverBudget(t *testing.T) {
	f := newFleet(t)
	f.collect()
	m0 := time.Date(2026, 11, 17, 10, 0, 0, 0, tz)
	var b strings.Builder
	n := 0
	for b.Len() < budget*2 {
		b.WriteString(shopLine(m0.Add(time.Duration(n%60)*time.Second), 200, 0.01))
		n++
	}
	f.append("/var/log/nginx/shop.access.log", b.String())
	f.now = m0.Add(5 * time.Minute)

	var got int
	var tr []Traffic
	for i := 0; i < 5; i++ {
		s := f.collect()
		got += len(lines(s, "/var/log/nginx/shop.access.log"))
		if i == 0 && len(s.Traffic) != 0 {
			t.Errorf("minute closed while its lines are still being read: %+v", s.Traffic)
		}
		tr = append(tr, traffic(s, shop)...)
	}
	if got != n || len(tr) != 1 || tr[0].Requests != uint64(n) {
		t.Errorf("lines %d of %d, traffic %+v", got, n, tr)
	}
}

func TestCollectorPaused(t *testing.T) {
	f := newFleet(t)
	f.collect()
	paused := true
	f.c.Paused = func() bool { return paused }
	f.append("/var/log/nginx/shop.access.log", shopLine(f.now, 200, 0.1))
	if s := f.collect(); !s.empty() {
		t.Errorf("paused: %+v", s)
	}
	paused = false
	if s := f.collect(); len(s.Files) != 1 {
		t.Errorf("resumed: %+v", s)
	}
}

func TestCollectorErrors(t *testing.T) {
	f := newFleet(t)
	f.collect()
	refused := "2026/11/17 10:00:%02d [error] 812#812: *%d connect() failed (111: Connection refused) while connecting to upstream, client: 203.0.113.7, server: %s, request: \"GET / HTTP/1.1\", host: \"%s\"\n"
	var b strings.Builder
	fmt.Fprintf(&b, refused, 0, 100, "blog.example.com", "blog.example.com")
	fmt.Fprintf(&b, refused, 9, 200, "docs.example.com", "docs.example.com")
	b.WriteString("2026/11/17 10:00:10 [warn] 812#812: *300 an upstream response is buffered to a temporary file, client: 1.2.3.4, server: blog.example.com\n")
	b.WriteString("2026/11/17 10:00:11 [crit] 812#812: *301 SSL_do_handshake() failed, client: 1.2.3.4, server: 0.0.0.0:443\n") // no vhost
	b.WriteString("PHP message: second line of the crit entry\n")
	f.append("/var/log/nginx/error.log", b.String())
	f.append("/var/log/nginx/shop.error.log", "2026/11/17 10:00:12 [alert] 812#812: worker process 813 exited on signal 11\n")

	s := f.collect()
	el := lines(s, "/var/log/nginx/error.log")
	if len(el) != 5 {
		t.Fatalf("error.log lines = %+v", el)
	}
	if l := el[0]; l.VHost != blog || l.Level != "error" || l.Message != "connect() failed (111: Connection refused) while connecting to upstream" ||
		!l.Time.Equal(time.Date(2026, 11, 17, 10, 0, 0, 0, tz)) {
		t.Errorf("blog = %+v", l)
	}
	if el[1].VHost != docs || el[2].Level != "warn" || el[3].VHost != "" || el[3].Level != "crit" {
		t.Errorf("lines = %+v", el)
	}
	if c := el[4]; c.Level != "crit" || c.Message != "" || !c.Time.Equal(el[3].Time) || c.Text != "PHP message: second line of the crit entry" {
		t.Errorf("continuation = %+v", c)
	}
	if sl := lines(s, "/var/log/nginx/shop.error.log"); len(sl) != 1 || sl[0].VHost != shop || sl[0].Level != "alert" {
		t.Errorf("shop (own error log, one block: no server field needed) = %+v", sl)
	}
}

func TestVHostMatching(t *testing.T) {
	var x nameIndex
	x.exact = map[string]string{}
	x.add([]string{"shop.example.com", "www.shop.example.com"}, "shop.example.com")
	x.add([]string{"*.blog.example.com", ".docs.example.com", "mail.*", "~^api\\d+\\.example\\.com$"}, "multi")
	for host, want := range map[string]string{
		"WWW.shop.example.com:443": "shop.example.com",
		"a.blog.example.com":       "multi",
		"docs.example.com":         "multi",
		"x.docs.example.com":       "multi",
		"mail.example.org":         "multi",
		"api7.example.com":         "multi",
		"evil.example.com":         "",
		"":                         "",
	} {
		if got := x.match(host); got != want {
			t.Errorf("match(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestAnnotateUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	f := newFleet(t)
	if err := os.Chmod(f.abs("/var/log/nginx/shop.access.log"), 0o200); err != nil {
		t.Fatal(err)
	}
	res, err := discover.Discover(os.DirFS(f.root), discover.Options{})
	if err != nil {
		t.Fatal(err)
	}
	Annotate(os.DirFS(f.root), &res)
	for _, s := range res.Sites {
		has := slices.ContainsFunc(s.Warnings, func(w string) bool {
			return strings.Contains(w, "nginx log /var/log/nginx/shop.access.log is not readable by the agent")
		})
		if has != (s.Domains[0] == "shop.example.com") {
			t.Errorf("%v: warnings = %q", s.Domains, s.Warnings)
		}
	}
}
