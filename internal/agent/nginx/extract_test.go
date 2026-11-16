// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package nginx

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

func extractConf(t *testing.T, files map[string]string) (Config, []Warning) {
	t.Helper()
	dirs, warns := mustParse(t, mapFS(files))
	if len(warns) != 0 {
		t.Fatalf("parse warnings: %v", warns)
	}
	return Extract(dirs)
}

func extractHTTP(t *testing.T, body string) (Config, []string) {
	t.Helper()
	cfg, warns := extractConf(t, map[string]string{"/etc/nginx/nginx.conf": "http {\n" + body + "\n}\n"})
	var ws []string
	for _, w := range warns {
		ws = append(ws, w.Msg)
	}
	return cfg, ws
}

func TestExtractSelectsHTTPServersOnly(t *testing.T) {
	cfg, _ := extractConf(t, map[string]string{"/etc/nginx/nginx.conf": `
stream {
    upstream pg { server 127.0.0.1:5432; }
    server { listen 5433; proxy_pass pg; }
}
http {
    upstream app { server 127.0.0.1:3000; server 127.0.0.1:3001 backup; }
    server { server_name a.example.com; }
    server { server_name b.example.com; }
}
mail { server { listen 110; } }
`})
	var names []string
	for _, s := range cfg.Servers {
		names = append(names, s.Names...)
	}
	if !slices.Equal(names, []string{"a.example.com", "b.example.com"}) {
		t.Errorf("servers = %v", names)
	}
	if _, ok := cfg.Upstreams["pg"]; ok {
		t.Error("stream upstream leaked into http upstreams")
	}
	if got := cfg.Upstreams["app"].Servers; !slices.Equal(got, []string{"127.0.0.1:3000", "127.0.0.1:3001"}) {
		t.Errorf("upstream servers = %v (params must be dropped)", got)
	}
}

func TestExtractPathsAndLocations(t *testing.T) {
	cfg, warns := extractHTTP(t, `
server {
    root /var/www/app/public;
    location /.well-known/acme-challenge/ { root /var/www/letsencrypt; }
    location /static/ { alias /var/www/app/static/; }
    location ^~ /admin {
        location ~ \.php$ { fastcgi_pass unix:/run/php/php8.4-fpm.sock; }
    }
    if ($host = old.example.com) { return 301 https://new.example.com; }
    limit_except GET { proxy_pass http://127.0.0.1:9; }
}`)
	if len(warns) != 0 {
		t.Errorf("warnings: %v", warns)
	}
	s := cfg.Servers[0]
	want := []Path{
		{Kind: "root", Path: "/var/www/app/public", Location: ""},
		{Kind: "root", Path: "/var/www/letsencrypt", Location: "/.well-known/acme-challenge/"},
		{Kind: "alias", Path: "/var/www/app/static/", Location: "/static/"},
	}
	if !slices.Equal(s.Paths, want) {
		t.Errorf("paths:\n got %+v\nwant %+v", s.Paths, want)
	}
	if len(s.Backends) != 2 || s.Backends[0].Location != `~ \.php$` || s.Backends[1].Kind != "proxy" {
		t.Errorf("backends = %+v (nested location, limit_except)", s.Backends)
	}
	if s.Redirect != "" {
		t.Errorf("redirect = %q, return inside if must not count", s.Redirect)
	}
}

func TestExtractBackends(t *testing.T) {
	tests := map[string]struct {
		directive string
		want      Backend
		warn      string
	}{
		"fpm socket": {
			"fastcgi_pass unix:/var/run/php/php8.2-fpm.sock;",
			Backend{Kind: "fastcgi", Target: "unix:/var/run/php/php8.2-fpm.sock", Addrs: []string{"unix:/var/run/php/php8.2-fpm.sock"}}, "",
		},
		"fpm tcp": {
			"fastcgi_pass 127.0.0.1:9000;",
			Backend{Kind: "fastcgi", Target: "127.0.0.1:9000", Addrs: []string{"127.0.0.1:9000"}}, "",
		},
		"fpm upstream defined later": {
			"fastcgi_pass php74;",
			Backend{Kind: "fastcgi", Target: "php74", Upstream: "php74", Addrs: []string{"unix:/run/php/php7.4-fpm.sock"}}, "",
		},
		"fpm no port": {
			"fastcgi_pass 127.0.0.1;",
			Backend{Kind: "fastcgi", Target: "127.0.0.1", Addrs: []string{"127.0.0.1"}},
			`fastcgi_pass: no port in "127.0.0.1" and no upstream with that name`,
		},
		"proxy tcp": {
			"proxy_pass http://127.0.0.1:3001;",
			Backend{Kind: "proxy", Target: "http://127.0.0.1:3001", Addrs: []string{"127.0.0.1:3001"}}, "",
		},
		"proxy uri path": {
			"proxy_pass http://127.0.0.1:8000/api/;",
			Backend{Kind: "proxy", Target: "http://127.0.0.1:8000/api/", Addrs: []string{"127.0.0.1:8000"}}, "",
		},
		"proxy unix": {
			"proxy_pass http://unix:/run/gunicorn.sock;",
			Backend{Kind: "proxy", Target: "http://unix:/run/gunicorn.sock", Addrs: []string{"unix:/run/gunicorn.sock"}}, "",
		},
		"proxy unix with uri": {
			"proxy_pass http://unix:/run/gunicorn.sock:/api/;",
			Backend{Kind: "proxy", Target: "http://unix:/run/gunicorn.sock:/api/", Addrs: []string{"unix:/run/gunicorn.sock"}}, "",
		},
		"proxy upstream": {
			"proxy_pass http://app_front;",
			Backend{Kind: "proxy", Target: "http://app_front", Upstream: "app_front", Addrs: []string{"127.0.0.1:3000"}}, "",
		},
		"proxy dns https": {
			"proxy_pass https://api.partner.example/v2/;",
			Backend{Kind: "proxy", Target: "https://api.partner.example/v2/", Addrs: []string{"api.partner.example:443"}}, "",
		},
		"proxy localhost": {
			"proxy_pass http://localhost;",
			Backend{Kind: "proxy", Target: "http://localhost", Addrs: []string{"localhost:80"}}, "",
		},
		"proxy ipv6": {
			"proxy_pass http://[::1]:3000;",
			Backend{Kind: "proxy", Target: "http://[::1]:3000", Addrs: []string{"[::1]:3000"}}, "",
		},
		"proxy missing upstream": {
			"proxy_pass http://app_frnt;",
			Backend{Kind: "proxy", Target: "http://app_frnt", Addrs: []string{"app_frnt:80"}},
			`proxy_pass to host "app_frnt" (not an upstream), treated as DNS name`,
		},
		"uwsgi socket": {
			"uwsgi_pass unix:/run/uwsgi/app/docs/socket;",
			Backend{Kind: "uwsgi", Target: "unix:/run/uwsgi/app/docs/socket", Addrs: []string{"unix:/run/uwsgi/app/docs/socket"}}, "",
		},
		"uwsgi scheme": {
			"uwsgi_pass uwsgi://127.0.0.1:8000;",
			Backend{Kind: "uwsgi", Target: "uwsgi://127.0.0.1:8000", Addrs: []string{"127.0.0.1:8000"}}, "",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			cfg, warns := extractHTTP(t, `
server { location / { `+tt.directive+` } }
upstream php74 { server unix:/run/php/php7.4-fpm.sock; }
upstream app_front { server 127.0.0.1:3000; keepalive 64; }`)
			b := cfg.Servers[0].Backends
			tt.want.Location = "/"
			if len(b) != 1 || !backendEqual(b[0], tt.want) {
				t.Errorf("\n got %+v\nwant %+v", b, tt.want)
			}
			if got := strings.Join(warns, "; "); got != tt.warn {
				t.Errorf("warnings = %q, want %q", got, tt.warn)
			}
		})
	}
}

func backendEqual(a, b Backend) bool {
	return a.Kind == b.Kind && a.Target == b.Target && a.Upstream == b.Upstream &&
		a.Location == b.Location && slices.Equal(a.Addrs, b.Addrs)
}

func TestExtractVariablesSkipped(t *testing.T) {
	cfg, warns := extractHTTP(t, `
server {
    set $app_root /var/www/blog;
    root $app_root/public;
    location / { proxy_pass http://$backend; }
    location ~ \.php$ { fastcgi_pass unix:/run/php/php8.3-fpm.sock; }
}`)
	s := cfg.Servers[0]
	if len(s.Paths) != 0 || len(s.Backends) != 1 || s.Backends[0].Kind != "fastcgi" {
		t.Errorf("paths=%+v backends=%+v", s.Paths, s.Backends)
	}
	want := []string{
		"root uses a variable ($app_root/public), skipped",
		"proxy_pass uses a variable (http://$backend), skipped",
	}
	if !slices.Equal(warns, want) {
		t.Errorf("warnings = %q", warns)
	}
}

func TestExtractListen(t *testing.T) {
	tests := map[string]Listen{
		"80":                             {Addr: "*:80", Port: 80},
		"443 ssl":                        {Addr: "*:443", Port: 443, SSL: true},
		"[::]:443 ssl http2":             {Addr: "[::]:443", Port: 443, SSL: true},
		"80 default_server":              {Addr: "*:80", Port: 80, Default: true},
		"443 ssl default":                {Addr: "*:443", Port: 443, SSL: true, Default: true},
		"127.0.0.1:8080":                 {Addr: "127.0.0.1:8080", Port: 8080},
		"127.0.0.1":                      {Addr: "127.0.0.1:80", Port: 80},
		"*:8443 ssl reuseport backlog=1": {Addr: "*:8443", Port: 8443, SSL: true},
		"unix:/run/nginx-app.sock":       {Addr: "unix:/run/nginx-app.sock"},
	}
	for in, want := range tests {
		if got := parseListen(strings.Fields(in)); got != want {
			t.Errorf("listen %s: got %+v, want %+v", in, got, want)
		}
	}

	cfg, _ := extractHTTP(t, `server { server_name nolisten.example.com; }`)
	if got := cfg.Servers[0].Listens; len(got) != 1 || got[0] != (Listen{Addr: "*:80", Port: 80}) {
		t.Errorf("no listen: got %+v, want default *:80", got)
	}
}

func TestExtractRedirect(t *testing.T) {
	tests := map[string]string{
		"return 301 https://example.com$request_uri;": "https://example.com$request_uri",
		"return 308 https://example.com;":             "https://example.com",
		"return https://example.com;":                 "https://example.com",
		"return 404;":                                 "",
		`return 200 "ok";`:                            "",
	}
	for in, want := range tests {
		cfg, _ := extractHTTP(t, "server { "+in+" }")
		s := cfg.Servers[0]
		if s.Redirect != want {
			t.Errorf("%s: redirect = %q, want %q", in, s.Redirect, want)
		}
		if s.HasContent() {
			t.Errorf("%s: HasContent = true", in)
		}
	}
}

func TestExtractUpstreamRedefined(t *testing.T) {
	_, warns := extractHTTP(t, "upstream a { server 127.0.0.1:1; }\nupstream a { server 127.0.0.1:2; }")
	if len(warns) != 1 || !strings.HasPrefix(warns[0], `upstream "a" redefined, previous at /etc/nginx/nginx.conf:2`) {
		t.Errorf("warnings = %q", warns)
	}
}

func TestExtractModSecurity(t *testing.T) {
	cfg, warns := extractHTTP(t, `
modsecurity_rules_file /etc/nginx/modsec/main.conf;
server {
    server_name on.example.com;
    location /api/ {
        modsecurity off;
        location /api/upload { modsecurity_rules 'SecRuleEngine DetectionOnly'; }
    }
    location /static/ { root /var/www/static; }
    modsecurity on; # below the locations: still inherited by them
}
server {
    server_name off.example.com;
    modsecurity_rules_remote key https://rules.example.com/r.conf;
}
server {
    server_name bad.example.com;
    modsecurity yes;
}`)
	if !slices.Equal(warns, []string{"modsecurity: expected on or off"}) {
		t.Errorf("warnings = %q", warns)
	}
	main := ModSecRules{File: "/etc/nginx/modsec/main.conf"}

	on := cfg.Servers[0]
	if !on.ModSecurity.On || !slices.Equal(on.ModSecurity.Rules, []ModSecRules{main}) {
		t.Errorf("on.example.com = %+v", on.ModSecurity)
	}
	want := []ModSecurity{
		{On: false, Rules: []ModSecRules{main}, Location: "/api/"},
		{On: false, Rules: []ModSecRules{main, {Inline: "SecRuleEngine DetectionOnly"}}, Location: "/api/upload"},
	}
	if len(on.ModSecLocations) != len(want) {
		t.Fatalf("locations = %+v", on.ModSecLocations)
	}
	for i, w := range want {
		g := on.ModSecLocations[i]
		if g.On != w.On || g.Location != w.Location || !slices.Equal(g.Rules, w.Rules) {
			t.Errorf("location %d = %+v, want %+v", i, g, w)
		}
	}

	off := cfg.Servers[1].ModSecurity
	if off.On || !slices.Equal(off.Rules, []ModSecRules{main, {Remote: "https://rules.example.com/r.conf"}}) {
		t.Errorf("off.example.com = %+v", off)
	}
	if len(cfg.Servers[0].ModSecurity.Rules) != 1 {
		t.Error("a server's rules leaked into the http-level rules shared with others")
	}
}

// TestExtractGolden pins the full output for every fixture host. After an
// intentional change: go test ./internal/agent/nginx -run Golden -update
// and review the diff against ../testdata/README.md.
func TestExtractGolden(t *testing.T) {
	for _, h := range fixtureHosts(t) {
		name := filepath.Base(h)
		t.Run(name, func(t *testing.T) {
			dirs, pw := mustParse(t, os.DirFS(h))
			cfg, ew := Extract(dirs)
			got, err := json.MarshalIndent(struct {
				Config   Config    `json:"config"`
				Warnings []Warning `json:"warnings"`
			}{cfg, append(pw, ew...)}, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, '\n')

			golden := filepath.Join("testdata", name+".extract.golden.json")
			if *update {
				if err := os.WriteFile(golden, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("%v (run with -update to create)", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s differs; run with -update and review the diff", golden)
			}
		})
	}
}
