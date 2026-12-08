// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"fmt"
	"net/url"
	"testing"
)

func TestBucketMinutes(t *testing.T) {
	for b, want := range map[string]float64{"1 minute": 1, "5 minutes": 5, "2 hours": 120, "1 day": 1440, "bogus": 1} {
		if got := bucketMinutes(b); got != want {
			t.Errorf("bucketMinutes(%q) = %v, want %v", b, got, want)
		}
	}
	for k, r := range ranges {
		if bucketMinutes(r.bucket) == 1 && r.bucket != "1 minute" {
			t.Errorf("range %s: bucket %q not understood", k, r.bucket)
		}
	}
}

func TestServerNginx(t *testing.T) {
	e := setup(t)
	server, _ := seedFleet(e)
	// Two minutes in one 5-minute bucket: 600 requests → 120/min. Latency
	// weighted by count: (10·100 + 40·300) / 400 = 32.5.
	e.exec(`INSERT INTO nginx_traffic (time, server_id, vhost, requests, status_2xx, status_5xx, bytes, rt_count, rt_p50, rt_p95, rt_p99)
		VALUES (time_bucket('5 minutes', now() - interval '20 minutes'), $1, 'shop.example.com', 100, 90, 10, 1000, 100, 10, 50, 90),
		       (time_bucket('5 minutes', now() - interval '20 minutes') + interval '1 minute', $1, '_', 500, 500, 0, 4000, 300, 40, 60, 100),
		       (now() - interval '2 hours', $1, 'shop.example.com', 7, 7, 0, 0, NULL, NULL, NULL, NULL)`, server)
	e.exec(`INSERT INTO nginx_logs (time, server_id, id, kind, file, vhost, level, message, line) VALUES
		(now() - interval '10 minutes', $1, 1, 'error', '/e', 'shop.example.com', 'error', 'connect() failed', 'x'),
		(now() - interval '5 minutes', $1, 2, 'error', '/e', 'shop.example.com', 'error', 'connect() failed', 'y'),
		(now() - interval '5 minutes', $1, 3, 'error', '/e', 'shop.example.com', 'warn', 'buffered', 'z')`, server)

	c := e.client().login("viewer@example.com")
	var got struct {
		Bucket   string
		Requests int64
		Status5x int64 `json:"status_5xx"`
		Points   []struct {
			Requests, S2xx, S5xx float64
			RtP50                *float64 `json:"rt_p50"`
			UrtP50               *float64 `json:"urt_p50"`
		}
		VHosts []struct {
			VHost    string
			Requests int64
			RtP95    *float64 `json:"rt_p95"`
		}
		Errors []struct {
			VHost   string
			Message string
			Count   int64
		}
	}
	c.get(fmt.Sprintf("/servers/%d/nginx?range=6h", server), &got)
	if got.Bucket != "5 minutes" || got.Requests != 607 || got.Status5x != 10 || len(got.Points) != 2 {
		t.Fatalf("nginx = %+v", got)
	}
	p := got.Points[1]
	if p.Requests != 120 || p.S2xx != 118 || p.S5xx != 2 || p.RtP50 == nil || *p.RtP50 != 32.5 || p.UrtP50 != nil {
		t.Errorf("bucket = %+v (rt_p50 %v)", p, p.RtP50)
	}
	if got.Points[0].RtP50 != nil {
		t.Errorf("minute without $request_time: rt_p50 = %v, want null", *got.Points[0].RtP50)
	}
	if len(got.VHosts) != 2 || got.VHosts[0].VHost != "_" || got.VHosts[1].Requests != 107 || *got.VHosts[1].RtP95 != 50 {
		t.Errorf("vhosts = %+v", got.VHosts)
	}
	if len(got.Errors) != 1 || got.Errors[0].Count != 2 || got.Errors[0].VHost != "shop.example.com" {
		t.Errorf("errors (error and above) grouped by message = %+v", got.Errors)
	}

	c.get(fmt.Sprintf("/servers/%d/nginx?range=1h&vhost=shop.example.com", server), &got)
	// 1h has 1-minute buckets: the rates are the minutes' own counts.
	if got.Requests != 100 || len(got.Points) != 1 || got.Points[0].Requests != 100 {
		t.Errorf("1h, one vhost: %d requests, points %+v", got.Requests, got.Points)
	}
}

func TestServerNginxLogs(t *testing.T) {
	e := setup(t)
	server, _ := seedFleet(e)
	e.exec(`INSERT INTO nginx_logs (time, server_id, id, kind, file, vhost, remote_addr, method, uri, status, request_ms, level, message, line)
		SELECT now() - make_interval(secs => i), $1, i, 'access', '/var/log/nginx/shop.access.log', 'shop.example.com',
		       ('10.0.0.' || (i % 4))::inet, CASE WHEN i % 2 = 0 THEN 'GET' ELSE 'POST' END, '/api/orders?page=' || i,
		       CASE WHEN i % 10 = 0 THEN 502 ELSE 200 END, i * 10, '', '',
		       '10.0.0.' || (i % 4) || ' "GET /api/orders?page=' || i || ' HTTP/1.1" ' || CASE WHEN i % 10 = 0 THEN '502' ELSE '200' END || ' Mozilla_' || i
		FROM generate_series(1, 250) i`, server)
	e.exec(`INSERT INTO nginx_logs (time, server_id, id, kind, file, vhost, level, message, line) VALUES
		(now() - interval '1 minute', $1, 1000, 'error', '/var/log/nginx/error.log', '_', 'crit', 'SSL_do_handshake() failed', '[crit] SSL_do_handshake() failed 100%'),
		(now() - interval '2 hours', $1, 1001, 'error', '/var/log/nginx/error.log', '_', 'warn', 'old', '[warn] old')`, server)
	c := e.client().login("viewer@example.com")

	type page struct {
		Total int64
		Next  *string
		Lines []struct {
			ID        string
			Status    *int
			RequestMS *float64 `json:"request_ms"`
			Line      string
			Kind      string
		}
		Histogram []struct{ Total, Status5xx, Errors int64 } `json:"histogram"`
	}
	search := func(q string, extra ...string) page {
		t.Helper()
		var p page
		path := fmt.Sprintf("/servers/%d/nginx/logs?range=1h&q=%s", server, url.QueryEscape(q))
		for _, x := range extra {
			path += "&" + x
		}
		c.get(path, &p)
		return p
	}
	for q, want := range map[string]int64{
		"":                           251, // the 2h-old line is out of range
		"status:5xx":                 25,
		"status:502,404 kind:access": 25,
		"status:200-299":             225,
		"method:post":                125,
		"ip:10.0.0.0/30":             250,
		"ip:10.0.0.3":                62,
		"path:/api/orders?page=1":    111, // 1, 10-19, 100-199
		"rt:>=2000":                  51,
		"rt:1s..1.5s":                51,
		"host:shop.*":                250,
		"host:_":                     1,
		"level:error":                1,
		"kind:error":                 1,
		"file:error.log":             1,
		"mozilla_12":                 11, // ILIKE: case, and _ is literal
		`"page=12 HTTP"`:             1,
		"orders -mozilla_1":          250 - 111,
		"100%":                       1,
		"http://x.example":           0, // an unknown key is a word
	} {
		if p := search(q); p.Total != want || int64(len(p.Lines)) != min(want, 100) {
			t.Errorf("q=%q: total %d, %d lines, want %d", q, p.Total, len(p.Lines), want)
		}
	}

	// Pages: newest first, no line twice, the histogram on the first page only.
	seen := map[string]bool{}
	p := search("kind:access", "limit=100")
	if len(p.Histogram) == 0 || p.Next == nil {
		t.Fatalf("first page = %+v", p)
	}
	var n int
	for {
		for _, l := range p.Lines {
			if seen[l.ID] {
				t.Fatalf("line %s twice", l.ID)
			}
			seen[l.ID] = true
		}
		n += len(p.Lines)
		if p.Next == nil {
			break
		}
		p = search("kind:access", "limit=100", "before="+url.QueryEscape(*p.Next))
		if p.Histogram != nil {
			t.Errorf("histogram on a later page")
		}
	}
	if n != 250 {
		t.Errorf("paged %d lines, want 250", n)
	}

	for _, q := range []string{"status:abc", "ip:nope", "rt:fast", "level:loud", `"open`, "-status:500", "kind:access kind:error"} {
		if code, body := c.do("GET", fmt.Sprintf("/servers/%d/nginx/logs?q=%s", server, url.QueryEscape(q)), nil); code != 400 {
			t.Errorf("q=%q: %d %s, want 400", q, code, body)
		}
	}
}

func TestServerNginxIPs(t *testing.T) {
	e := setup(t)
	server, _ := seedFleet(e)
	// 10.0.0.1: 6×200 3×404 1×500; 10.0.0.2: 4×500; 10.0.0.3 on another vhost: 2×404.
	e.exec(`INSERT INTO nginx_logs (time, server_id, id, kind, file, vhost, remote_addr, status, bytes, line)
		SELECT now() - make_interval(mins => i), $1, i, 'access', '/a', v, a::inet, st, 100, 'x'
		FROM (VALUES (1, 'shop.example.com', '10.0.0.1', 200), (2, 'shop.example.com', '10.0.0.1', 200),
		             (3, 'shop.example.com', '10.0.0.1', 200), (4, 'shop.example.com', '10.0.0.1', 200),
		             (5, 'shop.example.com', '10.0.0.1', 200), (6, 'shop.example.com', '10.0.0.1', 200),
		             (7, 'shop.example.com', '10.0.0.1', 404), (8, 'shop.example.com', '10.0.0.1', 404),
		             (9, 'shop.example.com', '10.0.0.1', 404), (10, 'shop.example.com', '10.0.0.1', 500),
		             (11, 'shop.example.com', '10.0.0.2', 500), (12, 'shop.example.com', '10.0.0.2', 500),
		             (13, 'shop.example.com', '10.0.0.2', 500), (14, 'shop.example.com', '10.0.0.2', 500),
		             (15, '_', '10.0.0.3', 404), (16, '_', '10.0.0.3', 404)) AS x(i, v, a, st)`, server)
	e.exec(`INSERT INTO nginx_logs (time, server_id, id, kind, file, vhost, remote_addr, status, line) VALUES
		(now() - interval '3 hours', $1, 100, 'access', '/a', 'shop.example.com', '10.0.0.9', 200, 'old'),
		(now() - interval '1 minute', $1, 101, 'error', '/e', 'shop.example.com', NULL, NULL, 'error line'),
		(now() - interval '1 minute', $1, 102, 'access', '/a', 'shop.example.com', NULL, NULL, 'unparsed')`, server)

	type client struct {
		IP       string
		Requests int64
		S4xx     int64 `json:"status_4xx"`
		S5xx     int64 `json:"status_5xx"`
		Bytes    int64
	}
	var got struct {
		IPs      []client
		Statuses []struct {
			Status            int
			Requests, Clients int64
			IPs               []client
		}
	}
	c := e.client().login("viewer@example.com")
	c.get(fmt.Sprintf("/servers/%d/nginx/ips?range=1h", server), &got)
	if len(got.IPs) != 3 || got.IPs[0].IP != "10.0.0.1" || got.IPs[0].Requests != 10 || got.IPs[0].S4xx != 3 ||
		got.IPs[0].S5xx != 1 || got.IPs[0].Bytes != 1000 || got.IPs[1].IP != "10.0.0.2" || got.IPs[2].Requests != 2 {
		t.Fatalf("ips = %+v", got.IPs)
	}
	if len(got.Statuses) != 3 {
		t.Fatalf("statuses = %+v", got.Statuses)
	}
	s404, s500 := got.Statuses[1], got.Statuses[2]
	if got.Statuses[0].Status != 200 || s404.Status != 404 || s404.Requests != 5 || s404.Clients != 2 ||
		s404.IPs[0].IP != "10.0.0.1" || s404.IPs[0].Requests != 3 {
		t.Errorf("404 = %+v", s404)
	}
	if s500.Requests != 5 || s500.Clients != 2 || s500.IPs[0].IP != "10.0.0.2" || s500.IPs[0].Requests != 4 {
		t.Errorf("500 = %+v", s500)
	}

	c.get(fmt.Sprintf("/servers/%d/nginx/ips?range=1h&vhost=_", server), &got)
	if len(got.IPs) != 1 || got.IPs[0].IP != "10.0.0.3" || len(got.Statuses) != 1 || got.Statuses[0].Status != 404 {
		t.Errorf("vhost=_: ips %+v statuses %+v", got.IPs, got.Statuses)
	}
}

func TestParseLogQuery(t *testing.T) {
	q, err := parseLogQuery(`status:5xx,404 host:*.example.com path:/api "upstream timed out" -bot level:crit rt:>1.5s file:/var/log/nginx/a_b.log ip:2001:db8::1`)
	if err != nil {
		t.Fatal(err)
	}
	if len(q.Statuses) != 101 || q.Statuses[0] != 404 || q.Statuses[1] != 500 {
		t.Errorf("statuses = %v", q.Statuses)
	}
	if q.VHosts[0] != "%.example.com" || q.URIs[0] != "/api%" || q.Files[0] != `/var/log/nginx/a\_b.log` {
		t.Errorf("patterns = %q %q %q", q.VHosts, q.URIs, q.Files)
	}
	if q.Terms[0] != "%upstream timed out%" || q.Excl[0] != "%bot%" {
		t.Errorf("terms = %q excl = %q", q.Terms, q.Excl)
	}
	if fmt.Sprint(q.Levels) != "[alert crit emerg]" || q.MinMS == nil || *q.MinMS != 1500 || q.Nets[0] != "2001:db8::1/128" {
		t.Errorf("levels %v min %v nets %v", q.Levels, q.MinMS, q.Nets)
	}
}
