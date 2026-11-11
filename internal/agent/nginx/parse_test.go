// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package nginx

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

func mapFS(files map[string]string) fstest.MapFS {
	m := fstest.MapFS{}
	for name, data := range files {
		m[strings.TrimPrefix(name, "/")] = &fstest.MapFile{Data: []byte(data)}
	}
	return m
}

// find returns every directive with the given name, at any depth, in order.
func find(dirs []*Directive, name string) []*Directive {
	var out []*Directive
	for _, d := range dirs {
		if d.Name == name {
			out = append(out, d)
		}
		out = append(out, find(d.Block, name)...)
	}
	return out
}

// child returns the direct children with the given name.
func child(d *Directive, name string) []*Directive {
	var out []*Directive
	for _, c := range d.Block {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

func serverNames(dirs []*Directive) []string {
	var out []string
	for _, d := range find(dirs, "server_name") {
		out = append(out, strings.Join(d.Args, " "))
	}
	return out
}

func mustParse(t *testing.T, fsys fs.FS) ([]*Directive, []Warning) {
	t.Helper()
	dirs, warns, err := Parse(fsys, "/etc/nginx/nginx.conf")
	if err != nil {
		t.Fatal(err)
	}
	return dirs, warns
}

func TestParseTree(t *testing.T) {
	dirs, warns := mustParse(t, mapFS(map[string]string{
		"/etc/nginx/nginx.conf": `
user www-data;
events {}
http {
    server {
        listen 443 ssl;
        location / {
            location ~ \.php$ { fastcgi_pass unix:/run/php/php8.3-fpm.sock; }
        }
    }
}
`,
	}))
	if len(warns) != 0 {
		t.Errorf("warnings: %v", warns)
	}
	if len(dirs) != 3 || dirs[0].Name != "user" || dirs[1].Name != "events" || dirs[2].Name != "http" {
		t.Fatalf("top level = %v", dirs)
	}
	if dirs[0].IsBlock() {
		t.Error("user: IsBlock = true, want false")
	}
	if !dirs[1].IsBlock() || len(dirs[1].Block) != 0 {
		t.Errorf("events: want empty non-nil block, got %#v", dirs[1].Block)
	}
	fp := find(dirs, "fastcgi_pass")
	if len(fp) != 1 || fp[0].Args[0] != "unix:/run/php/php8.3-fpm.sock" || fp[0].Line != 8 || fp[0].File != "/etc/nginx/nginx.conf" {
		t.Errorf("fastcgi_pass = %+v", fp)
	}
	listen := find(dirs, "listen")
	if len(listen) != 1 || !slices.Equal(listen[0].Args, []string{"443", "ssl"}) {
		t.Errorf("listen = %+v", listen)
	}
}

func TestParseIncludes(t *testing.T) {
	dirs, warns := mustParse(t, mapFS(map[string]string{
		"/etc/nginx/nginx.conf": `
http {
    include mime.types;
    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/modules-enabled/*.conf;
    include sites-enabled/*;
}`,
		"/etc/nginx/mime.types":        `types { text/html html; }`,
		"/etc/nginx/conf.d/b.conf":     `upstream b { server 127.0.0.1:2; }`,
		"/etc/nginx/conf.d/a.conf":     `upstream a { server 127.0.0.1:1; }`,
		"/etc/nginx/conf.d/c.conf.bak": `upstream bak {}`,
		"/etc/nginx/sites-enabled/z.example.com": `
server {
    server_name z.example.com;
    include snippets/php.conf;
}`,
		"/etc/nginx/sites-enabled/a.example.com":      `server { server_name a.example.com; }`,
		"/etc/nginx/sites-enabled/.a.example.com.swp": `server { server_name swap; }`,
		"/etc/nginx/sites-enabled/sub/x.conf":         `server { server_name in-subdir; }`,
		// Relative include inside a nested file resolves against /etc/nginx, not the file's dir.
		"/etc/nginx/snippets/php.conf": `location ~ \.php$ { include snippets/fpm.conf; }`,
		"/etc/nginx/snippets/fpm.conf": `fastcgi_pass unix:/run/php/php8.2-fpm.sock;`,
	}))
	if len(warns) != 0 {
		t.Errorf("warnings: %v", warns)
	}

	var upstreams []string
	for _, u := range find(dirs, "upstream") {
		upstreams = append(upstreams, u.Args[0])
	}
	if !slices.Equal(upstreams, []string{"a", "b"}) {
		t.Errorf("upstreams = %v, want [a b] (sorted, *.conf only)", upstreams)
	}
	if got := serverNames(dirs); !slices.Equal(got, []string{"a.example.com", "z.example.com"}) {
		t.Errorf("server_names = %v, want sorted, no dotfile, no subdir", got)
	}
	if len(find(dirs, "include")) != 0 {
		t.Error("include directives left in tree")
	}

	// Included directives keep their own file and line.
	fp := find(dirs, "fastcgi_pass")
	if len(fp) != 1 || fp[0].File != "/etc/nginx/snippets/fpm.conf" || fp[0].Line != 1 {
		t.Fatalf("fastcgi_pass = %+v", fp)
	}
	// ...and are spliced where the include was: server > location > fastcgi_pass.
	// (find(dirs, "server") would also match "server" lines inside upstream blocks.)
	servers := child(find(dirs, "http")[0], "server")
	if len(servers) != 2 {
		t.Fatalf("http servers = %d, want 2", len(servers))
	}
	z := servers[1]
	loc := child(z, "location")
	if len(loc) != 1 || len(child(loc[0], "fastcgi_pass")) != 1 {
		t.Errorf("snippet not spliced into server z: %+v", z.Block)
	}
}

func TestParseWarnings(t *testing.T) {
	dirs, warns := mustParse(t, mapFS(map[string]string{
		"/etc/nginx/nginx.conf": `
http {
    include /etc/letsencrypt/options-ssl-nginx.conf;
    include sites-enabled/*;
    include loop.conf;
    include a b;
}`,
		"/etc/nginx/sites-enabled/good":   `server { server_name good.example.com; }`,
		"/etc/nginx/sites-enabled/broken": "server {\n    server_name broken.example.com;\n",
		"/etc/nginx/sites-enabled/quote":  "server { return 200 \"oops; }\n",
		"/etc/nginx/loop.conf":            `include loop2.conf;`,
		"/etc/nginx/loop2.conf":           `include loop.conf; server { server_name loop.example.com; }`,
	}))

	if got := serverNames(dirs); !slices.Equal(got, []string{"good.example.com", "loop.example.com"}) {
		t.Errorf("server_names = %v", got)
	}

	want := []string{
		"/etc/nginx/nginx.conf:3: include /etc/letsencrypt/options-ssl-nginx.conf: file not found",
		`/etc/nginx/sites-enabled/broken:2: unexpected end of file, expecting "}"; file skipped`,
		`/etc/nginx/sites-enabled/quote:1: unterminated "-quoted string; file skipped`,
		"/etc/nginx/loop2.conf:1: include loop.conf: cycle (/etc/nginx/nginx.conf -> /etc/nginx/loop.conf -> /etc/nginx/loop2.conf -> /etc/nginx/loop.conf), skipped",
		"/etc/nginx/nginx.conf:6: include: expected 1 argument, got 2",
	}
	var got []string
	for _, w := range warns {
		got = append(got, w.String())
	}
	if !slices.Equal(got, want) {
		t.Errorf("warnings:\n got: %s\nwant: %s", strings.Join(got, "\n      "), strings.Join(want, "\n      "))
	}
}

func TestParseIncludeDepth(t *testing.T) {
	files := map[string]string{"/etc/nginx/nginx.conf": "include d1.conf;"}
	for i := 1; i <= maxIncludeDepth+2; i++ {
		files["/etc/nginx/d"+strconv.Itoa(i)+".conf"] = "include d" + strconv.Itoa(i+1) + ".conf; marker" + strconv.Itoa(i) + ";"
	}
	dirs, warns := mustParse(t, mapFS(files))
	if len(warns) != 1 || !strings.Contains(warns[0].Msg, "nesting deeper than") {
		t.Fatalf("warnings = %v", warns)
	}
	if n := len(dirs); n != maxIncludeDepth {
		t.Errorf("got %d markers, want %d", n, maxIncludeDepth)
	}
}

func TestParseEntryErrors(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		_, _, err := Parse(fstest.MapFS{}, "/etc/nginx/nginx.conf")
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("err = %v, want fs.ErrNotExist", err)
		}
	})
	t.Run("relative entry", func(t *testing.T) {
		if _, _, err := Parse(fstest.MapFS{}, "etc/nginx/nginx.conf"); err == nil {
			t.Fatal("want error")
		}
	})

	tests := map[string]struct {
		conf string
		line int
		msg  string
	}{
		"stray close":     {"events {}\n}\n", 2, `unexpected "}"`},
		"missing close":   {"http {\n  server {\n}\n", 3, `unexpected end of file, expecting "}"`},
		"missing semi":    {"user www-data\n", 1, `unexpected end of file, expecting ";" or "{" after "user"`},
		"close for semi":  {"http { listen 80 }\n", 1, `unexpected "}", expecting ";" after "listen"`},
		"lone semicolon":  {"user a;\n;\n", 2, `unexpected ";"`},
		"lone open brace": {"{ }", 1, `unexpected "{"`},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, _, err := Parse(mapFS(map[string]string{"/etc/nginx/nginx.conf": tt.conf}), "/etc/nginx/nginx.conf")
			se, ok := errors.AsType[*SyntaxError](err)
			if !ok {
				t.Fatalf("err = %v, want *SyntaxError", err)
			}
			if se.File != "/etc/nginx/nginx.conf" || se.Line != tt.line || se.Msg != tt.msg {
				t.Errorf("got %s:%d %q, want line %d %q", se.File, se.Line, se.Msg, tt.line, tt.msg)
			}
		})
	}
}

// fixtureHosts returns the fixture root directories (testdata/web-*/etc/nginx exists).
func fixtureHosts(t *testing.T) []string {
	t.Helper()
	confs, err := filepath.Glob("../testdata/web-*/etc/nginx/nginx.conf")
	if err != nil || len(confs) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	hosts := make([]string, len(confs))
	for i, c := range confs {
		hosts[i] = filepath.Clean(filepath.Join(c, "../../.."))
	}
	return hosts
}

// TestParseFixtures parses every fictional host in ../testdata. The fixtures pass
// real `nginx -t` (../testdata/check.sh), so any warning here is a parser bug.
func TestParseFixtures(t *testing.T) {
	hosts := fixtureHosts(t)
	wantServers := map[string]int{ // server blocks under http (stream excluded)
		"web-laravel": 7,
		"web-django":  4,
		"web-next":    5,
		"web-mixed":   5,
	}
	for _, h := range hosts {
		name := filepath.Base(h)
		t.Run(name, func(t *testing.T) {
			dirs, warns := mustParse(t, os.DirFS(h))
			for _, w := range warns {
				t.Errorf("warning: %s", w)
			}
			var http *Directive
			for _, d := range dirs {
				if d.Name == "http" {
					http = d
				}
			}
			if http == nil {
				t.Fatal("no http block")
			}
			if got := len(child(http, "server")); got != wantServers[name] {
				t.Errorf("http servers = %d, want %d", got, wantServers[name])
			}
			for _, d := range find(dirs, "server_name") {
				for _, a := range d.Args {
					if strings.ContainsAny(a, "\r\n\t ") {
						t.Errorf("%s:%d: server_name arg %q contains whitespace", d.File, d.Line, a)
					}
				}
			}
		})
	}

	t.Run("web-django excludes .conf.save and keeps stream apart", func(t *testing.T) {
		dirs, _ := mustParse(t, os.DirFS("../testdata/web-django"))
		for _, a := range find(dirs, "alias") {
			if strings.Contains(a.Args[0], "portal-old") {
				t.Errorf("parsed %s, which sites-enabled/*.conf must not match", a.File)
			}
		}
		var stream *Directive
		for _, d := range dirs {
			if d.Name == "stream" {
				stream = d
			}
		}
		if stream == nil || len(child(stream, "server")) != 1 {
			t.Errorf("stream block = %+v", stream)
		}
	})

	t.Run("web-mixed regex server_name and snippet location", func(t *testing.T) {
		dirs, _ := mustParse(t, os.DirFS("../testdata/web-mixed"))
		want := []string{"tenants.example.com", "*.tenants.example.com", `~^(?<tenant>[a-z0-9-]{3,32})\.saas\.example\.com$`}
		var found bool
		for _, d := range find(dirs, "server_name") {
			if slices.Equal(d.Args, want) {
				found = true
				if d.Line != 4 {
					t.Errorf("tenants server_name line = %d, want 4", d.Line)
				}
			}
		}
		if !found {
			t.Errorf("tenants server_name not found; have %v", serverNames(dirs))
		}
		var socks []string
		for _, d := range find(dirs, "fastcgi_pass") {
			socks = append(socks, d.Args[0])
		}
		if !slices.Contains(socks, "unix:/run/php/php8.3-fpm.sock") || !slices.Contains(socks, "unix:/run/php/php8.1-fpm.sock") {
			t.Errorf("fastcgi_pass = %v, want snippet (8.3) and CRLF file (8.1) sockets", socks)
		}
	})
}
