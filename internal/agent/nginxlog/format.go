// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package nginxlog tails every access and error log the nginx configuration
// writes and sends their lines, parsed, plus per-minute traffic of each
// virtual host (Collector).
package nginxlog

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/copanhq/copan/internal/agent/nginx"
)

// Entry is what the agent uses of one access log line. Missing values are
// zero with their Has* flag false.
type Entry struct {
	Time        time.Time
	Host        string
	RemoteAddr  string
	Method, URI string // URI with the query string
	Status      int

	Bytes    int64
	HasBytes bool

	RequestMS       float64
	HasRequestTime  bool
	UpstreamMS      float64
	HasUpstreamTime bool
}

// Format is a compiled log_format.
type Format struct {
	Name string
	segs []seg
	// keys maps JSON keys of a JSON template to the variable they hold:
	// '{"status":"$status"}' → status: status.
	keys map[string]string
	// HasHost: lines say which virtual host served them, so a file shared by
	// several sites can be split.
	HasHost bool
}

// seg is a literal or a variable; exactly one is set.
type seg struct{ lit, v string }

var (
	varRe     = regexp.MustCompile(`\$(?:\{([A-Za-z0-9_]+)\}|([A-Za-z0-9_]+))`)
	jsonKeyRe = regexp.MustCompile(`"([^"\\]+)"\s*:\s*"?\$\{?([A-Za-z0-9_]+)\}?`)
)

// Compile turns a log_format into a line parser.
func Compile(f nginx.LogFormat) *Format {
	out := &Format{Name: f.Name, keys: map[string]string{}}
	rest := f.Format
	for {
		loc := varRe.FindStringSubmatchIndex(rest)
		if loc == nil {
			if rest != "" {
				out.segs = append(out.segs, seg{lit: rest})
			}
			break
		}
		if loc[0] > 0 {
			out.segs = append(out.segs, seg{lit: rest[:loc[0]]})
		}
		var name string
		if loc[2] >= 0 {
			name = rest[loc[2]:loc[3]] // ${name}
		} else {
			name = rest[loc[4]:loc[5]] // $name
		}
		out.segs = append(out.segs, seg{v: name})
		rest = rest[loc[1]:]
	}
	for _, m := range jsonKeyRe.FindAllStringSubmatch(f.Format, -1) {
		out.keys[m[1]] = m[2]
	}
	for _, s := range out.segs {
		if hostVars[s.v] {
			out.HasHost = true
		}
	}
	return out
}

var hostVars = map[string]bool{"host": true, "server_name": true, "http_host": true}

// Parse reads one line. A line starting with '{' is tried as JSON first
// (escape=json formats, or any JSON the format produces); everything else,
// and JSON that doesn't decode (escape=default turns '"' into \x22), is
// matched against the format's literals. ok is false for a line that fits
// neither or has no status: not a request line.
func (f *Format) Parse(line []byte) (e Entry, ok bool) {
	line = bytes.TrimRight(line, "\r\n")
	if len(line) > 0 && line[0] == '{' {
		if e, ok := f.parseJSON(line); ok {
			return e, true
		}
	}
	return f.parseText(line)
}

func (f *Format) parseText(line []byte) (Entry, bool) {
	var a assigner
	s := string(line)
	pos := 0
	for i, sg := range f.segs {
		if sg.v == "" {
			if !strings.HasPrefix(s[pos:], sg.lit) {
				return Entry{}, false
			}
			pos += len(sg.lit)
			continue
		}
		end := len(s)
		if i+1 < len(f.segs) {
			next := f.segs[i+1]
			if next.v != "" {
				// Two variables back to back: nothing tells them apart; the
				// first gets nothing. No sane format does this.
				continue
			}
			j := strings.Index(s[pos:], next.lit)
			if j < 0 {
				return Entry{}, false
			}
			end = pos + j
		}
		a.set(sg.v, s[pos:end])
		pos = end
	}
	return a.entry()
}

func (f *Format) parseJSON(line []byte) (Entry, bool) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return Entry{}, false
	}
	var a assigner
	for k, v := range m {
		name, ok := f.keys[k]
		if !ok {
			name, ok = jsonAliases[k]
		}
		if !ok {
			continue
		}
		switch v := v.(type) {
		case string:
			a.set(name, v)
		case json.Number:
			a.set(name, v.String())
		}
	}
	return a.entry()
}

// jsonAliases are the usual key names in JSON logs, for a line whose key
// the format's template doesn't name (a format the agent couldn't read, or
// lines written before a log_format change).
var jsonAliases = map[string]string{
	"status": "status", "request_time": "request_time", "upstream_response_time": "upstream_response_time",
	"request_method": "request_method", "method": "request_method", "request_uri": "request_uri", "uri": "uri",
	"path": "uri", "request": "request", "time_iso8601": "time_iso8601", "time_local": "time_local",
	"@timestamp": "time_any", "time": "time_any", "timestamp": "time_any", "msec": "msec",
	"body_bytes_sent": "body_bytes_sent", "bytes_sent": "bytes_sent", "host": "host",
	"server_name": "server_name", "http_host": "http_host",
	"remote_addr": "remote_addr", "client_ip": "remote_addr", "ip": "remote_addr",
}

// assigner collects variable values; precedence between variables that say
// the same thing (request_uri over uri, body_bytes_sent over bytes_sent) is
// applied in entry().
type assigner struct {
	e                    Entry
	status               bool
	host, srvName, hHost string
	reqURI, uri, request string
	method               string
	body, sent           int64
	hasBody, hasSent     bool
	t                    time.Time
}

func (a *assigner) set(name, v string) {
	if v == "-" || v == "" {
		return
	}
	switch name {
	case "status":
		if n, err := strconv.Atoi(v); err == nil && n >= 100 && n <= 999 {
			a.e.Status, a.status = n, true
		}
	case "time_local":
		if t, err := time.Parse("02/Jan/2006:15:04:05 -0700", v); err == nil {
			a.t = t
		}
	case "time_iso8601":
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			a.t = t
		}
	case "msec":
		if t, ok := unixFloat(v); ok {
			a.t = t
		}
	case "time_any":
		for _, l := range []string{time.RFC3339Nano, "02/Jan/2006:15:04:05 -0700"} {
			if t, err := time.Parse(l, v); err == nil {
				a.t = t
				return
			}
		}
		if t, ok := unixFloat(v); ok {
			a.t = t
		}
	case "request":
		a.request = v
	case "request_method":
		a.method = v
	case "request_uri":
		a.reqURI = v
	case "uri":
		a.uri = v
	case "body_bytes_sent":
		a.body, a.hasBody = atoi64(v)
	case "bytes_sent":
		a.sent, a.hasSent = atoi64(v)
	case "request_time":
		if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 0 {
			a.e.RequestMS, a.e.HasRequestTime = f*1000, true
		}
	case "upstream_response_time":
		// "0.012", "0.010, 0.004" (next upstream tried), "0.003 : 0.020"
		// (internal redirect), "-" for parts without an upstream: the total.
		var sum float64
		var any bool
		for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ':' || r == ' ' }) {
			if f, err := strconv.ParseFloat(p, 64); err == nil && f >= 0 {
				sum, any = sum+f, true
			}
		}
		if any {
			a.e.UpstreamMS, a.e.HasUpstreamTime = sum*1000, true
		}
	case "remote_addr":
		a.e.RemoteAddr = v
	case "host":
		a.host = v
	case "server_name":
		a.srvName = v
	case "http_host":
		a.hHost = v
	}
}

func (a *assigner) entry() (Entry, bool) {
	if !a.status {
		return Entry{}, false
	}
	e := a.e
	e.Time = a.t
	if a.request != "" {
		// "GET /path?x=1 HTTP/1.1"; garbage requests ("\x16\x03\x01...") have no spaces.
		if m, rest, ok := strings.Cut(a.request, " "); ok {
			e.Method = m
			e.URI, _, _ = strings.Cut(rest, " ")
		}
	}
	if a.method != "" {
		e.Method = a.method
	}
	switch {
	case a.reqURI != "":
		e.URI = a.reqURI
	case e.URI == "" && a.uri != "":
		e.URI = a.uri
	}
	switch {
	case a.hasBody:
		e.Bytes, e.HasBytes = a.body, true
	case a.hasSent:
		e.Bytes, e.HasBytes = a.sent, true
	}
	h := a.host
	if h == "" {
		h = a.srvName
	}
	if h == "" {
		h = a.hHost
	}
	e.Host = normHost(h)
	return e, true
}

func atoi64(v string) (int64, bool) {
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil && n >= 0
}

func unixFloat(v string) (time.Time, bool) {
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f <= 0 {
		return time.Time{}, false
	}
	sec := int64(f)
	return time.Unix(sec, int64((f-float64(sec))*1e9)), true
}
