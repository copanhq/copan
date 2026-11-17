// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package host

import (
	"context"
	"errors"
	"io/fs"
	"os/exec"
	"slices"
	"testing"
	"testing/fstest"
)

// Ubuntu 24.04 nginx package, abridged.
const ubuntuNginxV = `nginx version: nginx/1.24.0 (Ubuntu)
built with OpenSSL 3.0.13 30 Jan 2024
TLS SNI support enabled
configure arguments: --with-cc-opt='-g -O2' --prefix=/usr/share/nginx --conf-path=/etc/nginx/nginx.conf --with-http_ssl_module --add-dynamic-module=/build/nginx/debian/modules/http-geoip2
`

var ubuntuTLS = TLSLibrary{Name: "openssl", Version: "3.0.13"}

func nginxFS(loadModSec bool) fstest.MapFS {
	fsys := fstest.MapFS{
		"etc/nginx/nginx.conf": {Data: []byte("include /etc/nginx/modules-enabled/*.conf;\nevents {}\nhttp {}\n")},
	}
	if loadModSec {
		fsys["etc/nginx/modules-enabled/50-mod-http-modsecurity.conf"] = &fstest.MapFile{Data: []byte("load_module modules/ngx_http_modsecurity_module.so;\n")}
	}
	return fsys
}

func TestReadNginx(t *testing.T) {
	notFound := &exec.Error{Name: "nginx", Err: exec.ErrNotFound}
	for name, tt := range map[string]struct {
		fsys     fstest.MapFS
		live     bool
		out      string
		err      error
		want     *Nginx
		warnings []string
	}{
		"ubuntu, connector loaded": {
			fsys: nginxFS(true), live: true, out: ubuntuNginxV,
			want: &Nginx{Product: "nginx", Version: "1.24.0", ModSecurity: true, TLS: ubuntuTLS},
		},
		"no connector": {
			fsys: nginxFS(false), live: true, out: ubuntuNginxV,
			want: &Nginx{Product: "nginx", Version: "1.24.0", TLS: ubuntuTLS},
		},
		"compiled in": {
			fsys: fstest.MapFS{}, live: true,
			out:  "nginx version: openresty/1.25.3.1\nconfigure arguments: --prefix=/usr/local/openresty/nginx --add-module=../ModSecurity-nginx-1.0.3\n",
			want: &Nginx{Product: "openresty", Version: "1.25.3.1", ModSecurity: true},
		},
		"scan --root: config only": {
			fsys: nginxFS(true), live: false,
			want: &Nginx{ModSecurity: true},
		},
		"config without binary": {
			fsys: nginxFS(false), live: true, err: notFound,
			want:     &Nginx{},
			warnings: []string{"nginx config found, but no nginx binary in PATH; version unknown"},
		},
		"no nginx at all": {
			fsys: fstest.MapFS{}, live: true, err: notFound,
		},
		"binary fails": {
			fsys: fstest.MapFS{}, live: true, err: errors.New("exit status 1: permission denied"),
			warnings: []string{"nginx -V: exit status 1: permission denied"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := New(tt.fsys, Options{Live: tt.live})
			var calls []string
			c.runAll = func(_ context.Context, bin string, _ ...string) ([]byte, error) {
				calls = append(calls, bin)
				if bin == "/usr/local/nginx/sbin/nginx" {
					return nil, &fs.PathError{Op: "fork/exec", Path: bin, Err: fs.ErrNotExist}
				}
				return []byte(tt.out), tt.err
			}
			var h Host
			c.readNginx(context.Background(), &h)
			switch {
			case tt.want == nil && h.Nginx != nil:
				t.Errorf("nginx = %+v, want nil", *h.Nginx)
			case tt.want != nil && (h.Nginx == nil || *h.Nginx != *tt.want):
				t.Errorf("nginx = %+v, want %+v", h.Nginx, *tt.want)
			}
			if !slices.Equal(h.Warnings, tt.warnings) {
				t.Errorf("warnings = %q, want %q", h.Warnings, tt.warnings)
			}
			if !tt.live && len(calls) > 0 {
				t.Errorf("ran %q without Live", calls)
			}
		})
	}
}

func TestParseNginxVersion(t *testing.T) {
	for out, want := range map[string][2]string{
		"nginx version: nginx/1.27.3\n":           {"nginx", "1.27.3"},
		"nginx version: nginx/1.18.0 (Ubuntu)\n":  {"nginx", "1.18.0"},
		"Angie version: Angie/1.8.0\nbuilt by...": {"angie", "1.8.0"},
		"something else":                          {"", ""},
	} {
		p, v := parseNginxVersion([]byte(out))
		if p != want[0] || v != want[1] {
			t.Errorf("%q: got %q %q, want %q", out, p, v, want)
		}
	}
}
