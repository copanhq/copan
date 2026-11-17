// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package nginxlog

import (
	"math"
	"testing"
	"time"

	"github.com/copanhq/copan/internal/agent/nginx"
)

func mustParse(t *testing.T, f *Format, line string) Entry {
	t.Helper()
	e, ok := f.Parse([]byte(line))
	if !ok {
		t.Fatalf("%s: line not parsed: %s", f.Name, line)
	}
	return e
}

func TestParseCombined(t *testing.T) {
	f := Compile(nginx.Combined)
	e := mustParse(t, f, `203.0.113.7 - - [17/Nov/2026:10:41:07 +0500] "GET /catalog/shoes?page=2&token=secret HTTP/1.1" 200 5120 "https://shop.example.com/" "Mozilla/5.0 (X11; Linux x86_64) \x22quoted\x22"`+"\n")
	want := time.Date(2026, 11, 17, 5, 41, 7, 0, time.UTC)
	if !e.Time.Equal(want) || e.Method != "GET" || e.URI != "/catalog/shoes?page=2&token=secret" || e.RemoteAddr != "203.0.113.7" || e.Status != 200 || e.Bytes != 5120 || !e.HasBytes {
		t.Errorf("entry = %+v", e)
	}
	if e.HasRequestTime || e.HasUpstreamTime || e.Host != "" || f.HasHost {
		t.Errorf("combined has no times or host: %+v", e)
	}

	// Garbage requests nginx logs as 400 still count, without method/uri.
	e = mustParse(t, f, `198.51.100.1 - - [17/Nov/2026:10:41:08 +0500] "\x16\x03\x01\x02\x00\x01\x00" 400 157 "-" "-"`)
	if e.Status != 400 || e.Method != "" || e.URI != "" {
		t.Errorf("garbage request = %+v", e)
	}

	for _, bad := range []string{"", "not a log line", `203.0.113.7 - - [17/Nov/2026:10:41:07 +0500] "GET / HTTP/1.1" - 0 "-" "-"`} {
		if _, ok := f.Parse([]byte(bad)); ok {
			t.Errorf("parsed %q", bad)
		}
	}
}

func TestParseCustom(t *testing.T) {
	// The format as written in nginx.conf, after the lexer joined the strings.
	f := Compile(nginx.LogFormat{Name: "timed", Format: `$remote_addr - $remote_user [$time_local] "$request" ` +
		`$status $body_bytes_sent "$http_referer" "$http_user_agent" ` +
		`host=$host rt=$request_time urt="${upstream_response_time}" t=$time_iso8601`})
	if !f.HasHost {
		t.Error("HasHost = false")
	}
	e := mustParse(t, f, `203.0.113.7 - alice [17/Nov/2026:10:41:07 +0500] "POST /api/orders HTTP/2.0" 502 0 "-" "curl/8.5" host=API.Example.com rt=1.503 urt="1.000, 0.502" t=2026-11-17T10:41:07+05:00`)
	if e.Status != 502 || e.Method != "POST" || e.URI != "/api/orders" || e.Host != "api.example.com" {
		t.Errorf("entry = %+v", e)
	}
	if !e.HasRequestTime || e.RequestMS != 1503 || !e.HasUpstreamTime || math.Abs(e.UpstreamMS-1502) > 1e-9 {
		t.Errorf("times = %v %v", e.RequestMS, e.UpstreamMS)
	}

	// No upstream (static file): "-" leaves upstream time unset.
	e = mustParse(t, f, `203.0.113.7 - - [17/Nov/2026:10:41:07 +0500] "GET /app.css HTTP/1.1" 304 0 "-" "x" host=api.example.com rt=0.000 urt="-" t=2026-11-17T10:41:07+05:00`)
	if e.HasUpstreamTime || !e.HasRequestTime || e.RequestMS != 0 {
		t.Errorf("static = %+v", e)
	}

	// Method and path from their own variables; $bytes_sent when there is no body size.
	f = Compile(nginx.LogFormat{Name: "split", Format: `$msec|$http_host|$request_method|$request_uri|$status|$bytes_sent|$request_time`})
	e = mustParse(t, f, `1795412467.250|shop.example.com:8443|DELETE|/cart/1?x=y|204|312|0.004`)
	if e.Method != "DELETE" || e.URI != "/cart/1?x=y" || e.Host != "shop.example.com" || e.Bytes != 312 || e.RequestMS != 4 ||
		e.Time.UnixMilli() != 1795412467250 {
		t.Errorf("split = %+v", e)
	}
}

func TestParseJSON(t *testing.T) {
	// log_format json escape=json '{"time":"$time_iso8601","host":"$host",' '"req":"$request",'
	// '"status":$status,"rt":$request_time,"urt":"$upstream_response_time","bytes":$body_bytes_sent}';
	f := Compile(nginx.LogFormat{Name: "json", Escape: "json", Format: `{"time":"$time_iso8601","host":"$host",` +
		`"req":"$request","status":$status,"rt":$request_time,"urt":"$upstream_response_time","bytes":$body_bytes_sent}`})
	e := mustParse(t, f, `{"time":"2026-11-17T10:41:07+05:00","host":"shop.example.com","req":"GET /search?q=\"shoes\" HTTP/1.1","status":503,"rt":0.250,"urt":"0.249","bytes":1024}`)
	if e.Status != 503 || e.URI != `/search?q="shoes"` || e.Method != "GET" || e.Host != "shop.example.com" || e.RequestMS != 250 ||
		e.UpstreamMS != 249 || e.Bytes != 1024 || e.Time.IsZero() {
		t.Errorf("json = %+v", e)
	}

	// JSON is detected per line: a combined-format file with JSON lines
	// mixed in (a format change before the reload), using the usual key names.
	c := Compile(nginx.Combined)
	e = mustParse(t, c, `{"@timestamp":"2026-11-17T05:41:07Z","method":"PUT","path":"/x?y","status":"201","request_time":"0.010"}`)
	if e.Status != 201 || e.Method != "PUT" || e.URI != "/x?y" || e.RequestMS != 10 {
		t.Errorf("aliases = %+v", e)
	}

	// escape=default writes '"' inside values as \x22: not JSON any more, but
	// the template still matches as text.
	d := Compile(nginx.LogFormat{Name: "jsonish", Format: `{"status":"$status","uri":"$request_uri","ua":"$http_user_agent"}`})
	e = mustParse(t, d, `{"status":"404","uri":"/a","ua":"say \x22hi\x22"}`)
	if e.Status != 404 || e.URI != "/a" {
		t.Errorf("jsonish = %+v", e)
	}
}

func TestParseError(t *testing.T) {
	loc := time.FixedZone("TMT", 5*3600)
	e, ok := ParseError([]byte(`2026/11/17 10:41:07 [error] 1234#1234: *5821 connect() failed (111: Connection refused) while connecting to upstream, client: 203.0.113.7, server: shop.example.com, request: "GET / HTTP/1.1", upstream: "http://127.0.0.1:3000/", host: "www.shop.example.com:443"`), loc)
	if !ok || e.Level != "error" || e.Message != "connect() failed (111: Connection refused) while connecting to upstream" ||
		e.Server != "shop.example.com" || e.Host != "www.shop.example.com" || !e.Time.Equal(time.Date(2026, 11, 17, 5, 41, 7, 0, time.UTC)) {
		t.Errorf("error = %+v", e)
	}
	e, ok = ParseError([]byte(`2026/11/17 10:41:07 [emerg] 77#77: bind() to 0.0.0.0:80 failed (98: Address already in use)`), loc)
	if !ok || e.Level != "emerg" || e.Message != "bind() to 0.0.0.0:80 failed (98: Address already in use)" || e.Server != "" {
		t.Errorf("emerg = %+v", e)
	}
	for _, bad := range []string{"PHP message: PHP Warning:  Undefined variable $x in /var/www/a.php on line 3", ""} {
		if _, ok := ParseError([]byte(bad), loc); ok {
			t.Errorf("parsed %q", bad)
		}
	}
}

func TestHistQuantiles(t *testing.T) {
	h := Hist{}
	for i := 1; i <= 1000; i++ {
		h.Add(float64(i)) // 1..1000 ms
	}
	for q, want := range map[float64]float64{0.5: 500, 0.95: 950, 0.99: 990} {
		if got := h.Quantile(q); math.Abs(got-want)/want > 0.015 {
			t.Errorf("p%v = %v, want ~%v", q*100, got, want)
		}
	}
	z := Hist{}
	z.Add(0)
	z.Add(0)
	if z.Quantile(0.99) != 0 || (Hist{}).Quantile(0.5) != 0 {
		t.Error("zero durations")
	}
}
