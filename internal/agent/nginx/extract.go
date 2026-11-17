// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package nginx

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Config is the part of an nginx configuration that matters for site discovery.
type Config struct {
	Servers    []Server             `json:"servers"`
	Upstreams  map[string]Upstream  `json:"upstreams"`
	LogFormats map[string]LogFormat `json:"log_formats,omitempty"` // http-level log_format, by name
	// The main level's error_log (nginx's own errors, not tied to a server
	// block); nginx's default when not set.
	ErrorLogs []ErrorLog `json:"error_logs,omitempty"`
}

// Upstream is an http-level upstream block.
type Upstream struct {
	Name    string   `json:"name"`
	Servers []string `json:"servers"` // addresses only: "unix:/run/gunicorn/portal.sock", "127.0.0.1:8001"
	File    string   `json:"file"`
	Line    int      `json:"line"`
}

// Server is one http-level server block.
type Server struct {
	Names    []string  `json:"names"` // as written: "_", "*.x", ".x", "~regex", "" are kept
	Listens  []Listen  `json:"listens"`
	Paths    []Path    `json:"paths"`
	Backends []Backend `json:"backends"`
	Redirect string    `json:"redirect,omitempty"` // server-level return 301|302|307|308 <url>, or return <url>
	File     string    `json:"file"`
	Line     int       `json:"line"`

	// ModSecurity is the connector config in effect for the server block,
	// http-level settings included. ModSecLocations are the locations that set
	// their own (nested locations inherit from the enclosing one).
	ModSecurity     ModSecurity   `json:"modsecurity,omitzero"`
	ModSecLocations []ModSecurity `json:"modsecurity_locations,omitempty"`

	// Where the block logs, inherited levels and nginx defaults resolved.
	// Empty AccessLogs: "access_log off".
	AccessLogs []AccessLog `json:"access_logs,omitempty"`
	ErrorLogs  []ErrorLog  `json:"error_logs,omitempty"`
	// Logs that locations (and ifs) inside the block set for themselves.
	LocationAccessLogs []AccessLog `json:"location_access_logs,omitempty"`
	LocationErrorLogs  []ErrorLog  `json:"location_error_logs,omitempty"`
}

// ModSecurity is the ModSecurity-nginx connector configuration at one level.
// nginx merges it after reading the whole block, so a directive written below
// a location still applies to that location.
type ModSecurity struct {
	On       bool          `json:"on,omitempty"`       // `modsecurity on`; nginx's default is off
	Rules    []ModSecRules `json:"rules,omitempty"`    // inherited first, in config order
	Location string        `json:"location,omitempty"` // only in Server.ModSecLocations
}

// ModSecRules is one modsecurity_rules_file, modsecurity_rules or
// modsecurity_rules_remote directive. Exactly one field is set.
type ModSecRules struct {
	File   string `json:"file,omitempty"`   // as written; relative paths are under the nginx prefix
	Inline string `json:"inline,omitempty"` // rule text
	Remote string `json:"remote,omitempty"` // URL; contents unknown to the agent
}

// HasContent reports whether the server serves files or passes requests on.
// False means a redirect, a Certbot stub, "return 404", stub_status and the like.
func (s Server) HasContent() bool { return len(s.Paths) > 0 || len(s.Backends) > 0 }

type Listen struct {
	Addr    string `json:"addr"` // "*:80", "[::]:443", "127.0.0.1:8080", "unix:/run/x.sock"
	Port    int    `json:"port,omitempty"`
	SSL     bool   `json:"ssl,omitempty"`
	Default bool   `json:"default,omitempty"` // default_server, or the legacy "default"
}

type Path struct {
	Kind     string `json:"kind"`     // "root" | "alias"
	Path     string `json:"path"`     // "/var/www/shop/public"
	Location string `json:"location"` // "" at server level, else the location args: "/static/", "~ \\.php$"
}

type Backend struct {
	Kind     string   `json:"kind"`               // "fastcgi" | "proxy" | "uwsgi"
	Target   string   `json:"target"`             // the directive argument as written
	Upstream string   `json:"upstream,omitempty"` // set when Target names an upstream
	Addrs    []string `json:"addrs"`              // resolved: "unix:/run/php/php8.2-fpm.sock", "127.0.0.1:3000"
	Location string   `json:"location"`
}

var backendKinds = map[string]string{
	"fastcgi_pass": "fastcgi",
	"proxy_pass":   "proxy",
	"uwsgi_pass":   "uwsgi",
}

// Extract collects http-level servers and upstreams from a parsed config. It
// is a pure function of the tree: no filesystem access, no stack detection.
// Servers inside stream/mail and "server" lines inside upstream blocks are
// not websites and are ignored.
func Extract(dirs []*Directive) (Config, []Warning) {
	e := &extractor{cfg: Config{Servers: []Server{}, Upstreams: map[string]Upstream{}, LogFormats: map[string]LogFormat{}}}

	var https []*Directive
	for _, d := range dirs {
		if d.Name == "http" && d.IsBlock() {
			https = append(https, d)
		}
	}
	mainLogs := e.levelLogs(dirs)
	mainLogs.access = nil // not allowed outside http
	e.cfg.ErrorLogs = mainLogs.errors
	if e.cfg.ErrorLogs == nil {
		e.cfg.ErrorLogs = []ErrorLog{{Path: DefaultErrorLog, Level: "error"}}
	}
	for _, h := range https {
		e.logFormats(h.Block)
	}
	// Upstreams first: a server may reference one defined later or in another file.
	for _, h := range https {
		for _, d := range h.Block {
			if d.Name == "upstream" && d.IsBlock() {
				e.upstream(d)
			}
		}
	}
	for _, h := range https {
		ms, _ := e.modsec(ModSecurity{}, h.Block)
		hl := e.levelLogs(h.Block).inherit(mainLogs)
		for _, d := range h.Block {
			if d.Name == "server" && d.IsBlock() {
				e.cfg.Servers = append(e.cfg.Servers, e.server(d, ms, hl))
			}
		}
	}
	return e.cfg, e.warnings
}

// modsec applies a block's own ModSecurity directives to the inherited
// config. own reports whether the block has any. The directives are allowed
// in http, server and location only, so nested if/limit_except are not read.
func (e *extractor) modsec(parent ModSecurity, block []*Directive) (ms ModSecurity, own bool) {
	ms = ModSecurity{On: parent.On, Rules: slices.Clone(parent.Rules)}
	for _, d := range block {
		switch d.Name {
		case "modsecurity":
			if len(d.Args) != 1 || (d.Args[0] != "on" && d.Args[0] != "off") {
				e.warn(d, "modsecurity: expected on or off")
				continue
			}
			ms.On, own = d.Args[0] == "on", true
		case "modsecurity_rules_file", "modsecurity_rules", "modsecurity_rules_remote":
			want := 1
			if d.Name == "modsecurity_rules_remote" {
				want = 2 // key url
			}
			if len(d.Args) != want {
				e.warn(d, "%s: expected %d argument(s), got %d", d.Name, want, len(d.Args))
				continue
			}
			var r ModSecRules
			switch d.Name {
			case "modsecurity_rules_file":
				r.File = d.Args[0]
			case "modsecurity_rules":
				r.Inline = d.Args[0]
			default:
				r.Remote = d.Args[1]
			}
			ms.Rules, own = append(ms.Rules, r), true
		}
	}
	return ms, own
}

type extractor struct {
	cfg      Config
	warnings []Warning
}

func (e *extractor) warn(d *Directive, format string, args ...any) {
	e.warnings = append(e.warnings, Warning{File: d.File, Line: d.Line, Msg: fmt.Sprintf(format, args...)})
}

func (e *extractor) upstream(d *Directive) {
	if len(d.Args) != 1 {
		e.warn(d, "upstream: expected 1 argument, got %d", len(d.Args))
		return
	}
	name := d.Args[0]
	if prev, ok := e.cfg.Upstreams[name]; ok {
		e.warn(d, "upstream %q redefined, previous at %s:%d", name, prev.File, prev.Line)
	}
	u := Upstream{Name: name, Servers: []string{}, File: d.File, Line: d.Line}
	for _, c := range d.Block {
		if c.Name == "server" && len(c.Args) > 0 {
			u.Servers = append(u.Servers, c.Args[0]) // drop weight=, backup, max_fails= ...
		}
	}
	e.cfg.Upstreams[name] = u
}

func (e *extractor) server(d *Directive, httpMS ModSecurity, httpLogs logs) Server {
	s := Server{
		Names:    []string{},
		Listens:  []Listen{},
		Paths:    []Path{},
		Backends: []Backend{},
		File:     d.File,
		Line:     d.Line,
	}
	s.ModSecurity, _ = e.modsec(httpMS, d.Block)
	s.AccessLogs, s.ErrorLogs = serverLogs(e.levelLogs(d.Block), httpLogs)
	e.walk(&s, d.Block, "", true, s.ModSecurity)
	if len(s.Listens) == 0 {
		s.Listens = append(s.Listens, Listen{Addr: "*:80", Port: 80}) // nginx default
	}
	return s
}

// walk visits a server body. top is true only for the server's own directives;
// nested blocks (location, if, limit_except) contribute paths and backends only.
func (e *extractor) walk(s *Server, dirs []*Directive, loc string, top bool, ms ModSecurity) {
	for _, d := range dirs {
		switch d.Name {
		case "server_name":
			if top {
				if len(d.Args) == 0 {
					e.warn(d, "server_name: missing argument")
				}
				s.Names = append(s.Names, d.Args...)
			}
		case "listen":
			if top {
				if len(d.Args) == 0 {
					e.warn(d, "listen: missing argument")
					continue
				}
				s.Listens = append(s.Listens, parseListen(d.Args))
			}
		case "return":
			if top && s.Redirect == "" {
				s.Redirect = redirectTarget(d.Args)
			}
		case "root", "alias":
			e.path(s, d, loc)
		case "fastcgi_pass", "proxy_pass", "uwsgi_pass":
			e.backend(s, d, loc)
		case "location":
			if d.IsBlock() {
				l := strings.Join(d.Args, " ")
				lms, own := e.modsec(ms, d.Block)
				if own {
					lms.Location = l
					s.ModSecLocations = append(s.ModSecLocations, lms)
				}
				e.locationLogs(s, d.Block)
				e.walk(s, d.Block, l, false, lms)
			}
		default:
			if d.IsBlock() { // if, limit_except
				e.locationLogs(s, d.Block)
				e.walk(s, d.Block, loc, false, ms)
			}
		}
	}
}

func (e *extractor) path(s *Server, d *Directive, loc string) {
	if len(d.Args) != 1 {
		e.warn(d, "%s: missing argument", d.Name)
		return
	}
	p := d.Args[0]
	if strings.Contains(p, "$") {
		e.warn(d, "%s uses a variable (%s), skipped", d.Name, p)
		return
	}
	s.Paths = append(s.Paths, Path{Kind: d.Name, Path: p, Location: loc})
}

func (e *extractor) backend(s *Server, d *Directive, loc string) {
	if len(d.Args) == 0 {
		e.warn(d, "%s: missing argument", d.Name)
		return
	}
	target := d.Args[0]
	if strings.Contains(target, "$") {
		e.warn(d, "%s uses a variable (%s), skipped", d.Name, target)
		return
	}

	kind := backendKinds[d.Name]
	addr, defaultPort := target, ""
	switch kind {
	case "proxy":
		var ok bool
		addr, defaultPort, ok = proxyAddr(target)
		if !ok {
			e.warn(d, "proxy_pass: unsupported target %q, skipped", target)
			return
		}
	case "uwsgi":
		addr, defaultPort = strings.TrimPrefix(strings.TrimPrefix(target, "suwsgi://"), "uwsgi://"), ""
	}

	b := Backend{Kind: kind, Target: target, Location: loc}
	switch {
	case strings.HasPrefix(addr, "unix:"):
		b.Addrs = []string{addr}
	case e.cfg.Upstreams[addr].Name != "":
		b.Upstream = addr
		b.Addrs = slices.Clone(e.cfg.Upstreams[addr].Servers)
	case hasPort(addr):
		b.Addrs = []string{addr}
	default:
		// No port and not an upstream: a DNS name or IP literal.
		if defaultPort == "" {
			e.warn(d, "%s: no port in %q and no upstream with that name", d.Name, target)
			b.Addrs = []string{addr}
			break
		}
		if looksLikeUpstreamName(addr) {
			e.warn(d, "%s to host %q (not an upstream), treated as DNS name", d.Name, addr)
		}
		b.Addrs = []string{net.JoinHostPort(strings.Trim(addr, "[]"), defaultPort)}
	}
	s.Backends = append(s.Backends, b)
}

// proxyAddr extracts the address from a proxy_pass URL:
//
//	http://127.0.0.1:3001         → 127.0.0.1:3001
//	https://api.example.com/v1/   → api.example.com (default port 443)
//	http://unix:/run/g.sock:/api/ → unix:/run/g.sock
func proxyAddr(target string) (addr, defaultPort string, ok bool) {
	var rest string
	switch {
	case strings.HasPrefix(target, "http://"):
		rest, defaultPort = target[len("http://"):], "80"
	case strings.HasPrefix(target, "https://"):
		rest, defaultPort = target[len("https://"):], "443"
	default:
		return "", "", false
	}
	if sock, ok := strings.CutPrefix(rest, "unix:"); ok {
		// The socket path ends at the next ':' (the URI follows it).
		if i := strings.IndexByte(sock, ':'); i >= 0 {
			sock = sock[:i]
		}
		if sock == "" {
			return "", "", false
		}
		return "unix:" + sock, "", true
	}
	if i := strings.IndexAny(rest, "/?"); i >= 0 {
		rest = rest[:i]
	}
	if rest == "" {
		return "", "", false
	}
	return rest, defaultPort, true
}

func hasPort(addr string) bool {
	_, port, err := net.SplitHostPort(addr)
	return err == nil && port != ""
}

// looksLikeUpstreamName: a dotless, non-IP, non-localhost host is far more
// likely a mistyped or missing upstream than a real DNS name.
func looksLikeUpstreamName(host string) bool {
	if host == "localhost" || strings.Contains(host, ".") {
		return false
	}
	_, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err != nil
}

func parseListen(args []string) Listen {
	var l Listen
	addr := args[0]
	switch {
	case strings.HasPrefix(addr, "unix:"):
		l.Addr = addr
	case isDigits(addr):
		l.Addr = "*:" + addr
		l.Port, _ = strconv.Atoi(addr)
	default:
		if _, port, err := net.SplitHostPort(addr); err == nil {
			l.Addr = addr
			l.Port, _ = strconv.Atoi(port)
		} else { // address without port: "127.0.0.1", "[::1]", "localhost"
			l.Addr = addr + ":80"
			l.Port = 80
		}
	}
	for _, a := range args[1:] {
		switch a {
		case "ssl":
			l.SSL = true
		case "default_server", "default":
			l.Default = true
		}
	}
	return l
}

// redirectTarget returns the URL of a redirecting return directive, or "".
//
//	return 301 https://example.com$request_uri;  → https://example.com$request_uri
//	return https://example.com;                  → https://example.com (implicit 302)
//	return 404;                                  → ""
func redirectTarget(args []string) string {
	switch len(args) {
	case 1:
		if isURL(args[0]) {
			return args[0]
		}
	case 2:
		switch args[0] {
		case "301", "302", "303", "307", "308":
			return args[1]
		}
	}
	return ""
}

func isURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "$scheme")
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
