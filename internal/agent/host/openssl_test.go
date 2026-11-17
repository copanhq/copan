// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package host

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"testing"
	"testing/fstest"
)

func TestParseOpenSSLVersion(t *testing.T) {
	for out, want := range map[string]TLSLibrary{
		// Ubuntu 24.04
		"OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)\n": {Name: "openssl", Version: "3.0.13"},
		// CLI older than the library it loads (libssl upgraded, binary not)
		"OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.13 30 Jan 2024)\n": {Name: "openssl", Version: "3.0.13", BuiltVersion: "3.0.2"},
		// Ubuntu 20.04, Debian 11: 1.1.1 has no "(Library: ...)"
		"OpenSSL 1.1.1f  31 Mar 2020\n": {Name: "openssl", Version: "1.1.1f"},
		// CentOS 7
		"OpenSSL 1.0.2k-fips  26 Jan 2017\n": {Name: "openssl", Version: "1.0.2k-fips"},
		// Rocky 9
		"OpenSSL 3.2.2 4 Jun 2024 (Library: OpenSSL 3.2.2 4 Jun 2024)\n": {Name: "openssl", Version: "3.2.2"},
		// macOS
		"LibreSSL 3.3.6\n": {Name: "libressl", Version: "3.3.6"},
	} {
		got, ok := parseOpenSSLVersion([]byte(out))
		if !ok || got != want {
			t.Errorf("%q: got %+v %v, want %+v", out, got, ok, want)
		}
	}
	if got, ok := parseOpenSSLVersion([]byte("openssl: command garbled\n")); ok {
		t.Errorf("garbage parsed as %+v", got)
	}
}

func TestParseNginxTLS(t *testing.T) {
	for name, tt := range map[string]struct {
		out  string
		want TLSLibrary
		ok   bool
	}{
		"ubuntu": {out: ubuntuNginxV, want: ubuntuTLS, ok: true},
		"running differs": {
			out:  "nginx version: nginx/1.18.0 (Ubuntu)\nbuilt with OpenSSL 1.1.1f  31 Mar 2020 (running with OpenSSL 1.1.1w  11 Sep 2023)\nTLS SNI support enabled\n",
			want: TLSLibrary{Name: "openssl", Version: "1.1.1w", BuiltVersion: "1.1.1f"}, ok: true,
		},
		"openresty": {
			out:  "nginx version: openresty/1.25.3.2\nbuilt by gcc 11.4.0 (Ubuntu 11.4.0-1ubuntu1~22.04)\nbuilt with OpenSSL 3.0.15 3 Sep 2024\nTLS SNI support enabled\nconfigure arguments: --prefix=/usr/local/openresty/nginx\n",
			want: TLSLibrary{Name: "openssl", Version: "3.0.15"}, ok: true,
		},
		"libressl": {
			out:  "nginx version: nginx/1.26.2\nbuilt with LibreSSL 3.9.2\n",
			want: TLSLibrary{Name: "libressl", Version: "3.9.2"}, ok: true,
		},
		"boringssl": {
			out:  "nginx version: nginx/1.27.0\nbuilt with OpenSSL 1.1.1 (compatible; BoringSSL) (running with BoringSSL)\n",
			want: TLSLibrary{Name: "boringssl"}, ok: true,
		},
		"aws-lc": {
			out:  "nginx version: nginx/1.27.4\nbuilt with OpenSSL 1.1.1 (compatible; AWS-LC 1.34.2)\n",
			want: TLSLibrary{Name: "aws-lc", Version: "1.34.2"}, ok: true,
		},
		"no ssl": {out: "nginx version: nginx/1.24.0\nbuilt by gcc 13.2.0\nconfigure arguments: --without-http_ssl_module\n"},
	} {
		got, ok := parseNginxTLS([]byte(tt.out))
		if ok != tt.ok || got != tt.want {
			t.Errorf("%s: got %+v %v, want %+v %v", name, got, ok, tt.want, tt.ok)
		}
	}
}

func TestReadOpenSSL(t *testing.T) {
	for name, tt := range map[string]struct {
		live     bool
		out      string
		err      error
		want     *TLSLibrary
		warnings []string
	}{
		"ubuntu": {
			live: true, out: "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)\n",
			want: &TLSLibrary{Name: "openssl", Version: "3.0.13"},
		},
		"not installed": {live: true, err: &exec.Error{Name: "openssl", Err: exec.ErrNotFound}},
		"fails": {
			live: true, err: errors.New("exit status 1: error while loading shared libraries: libssl.so.3"),
			warnings: []string{"openssl version: exit status 1: error while loading shared libraries: libssl.so.3"},
		},
		"unrecognized": {
			live: true, out: "something else\n",
			warnings: []string{`openssl version: unrecognized output "something else"`},
		},
		"scan --root": {out: "OpenSSL 3.0.13 30 Jan 2024\n"},
	} {
		t.Run(name, func(t *testing.T) {
			c := New(fstest.MapFS{}, Options{Live: tt.live})
			var calls [][]string
			c.run = func(_ context.Context, bin string, args ...string) ([]byte, error) {
				calls = append(calls, append([]string{bin}, args...))
				return []byte(tt.out), tt.err
			}
			var h Host
			c.readOpenSSL(context.Background(), &h)
			switch {
			case tt.want == nil && h.OpenSSL != nil:
				t.Errorf("openssl = %+v, want nil", *h.OpenSSL)
			case tt.want != nil && (h.OpenSSL == nil || *h.OpenSSL != *tt.want):
				t.Errorf("openssl = %+v, want %+v", h.OpenSSL, *tt.want)
			}
			if !slices.Equal(h.Warnings, tt.warnings) {
				t.Errorf("warnings = %q, want %q", h.Warnings, tt.warnings)
			}
			if tt.live && (len(calls) != 1 || !slices.Equal(calls[0], []string{"openssl", "version"})) {
				t.Errorf("calls = %q", calls)
			}
			if !tt.live && len(calls) > 0 {
				t.Errorf("ran %q without Live", calls)
			}
		})
	}
}

// Ubuntu 24.04 (t64 rename: libssl3 left as config files), with libssl-dev.
const dpkgSSL = `ii |libssl-dev|3.0.13-0ubuntu3.6
rc |libssl3|3.0.2-0ubuntu1.18
ii |libssl3t64|3.0.13-0ubuntu3.6
ii |libssl1.1|1.1.1f-1ubuntu2.24
`

// RHEL 8 with the CLI package and EPEL's openssl3.
const rpmSSL = `openssl|1.1.1k|12.el8_9
openssl-libs|1.1.1k|12.el8_9
openssl3-libs|3.2.2|1.el8
`

func TestReadSSLPackages(t *testing.T) {
	dpkgMissing := &exec.Error{Name: "dpkg-query", Err: exec.ErrNotFound}
	rpmMissing := &exec.Error{Name: "rpm", Err: exec.ErrNotFound}
	for name, tt := range map[string]struct {
		openssl, nginx   string // versions; "" = not reported
		dpkg, rpm        string
		dpkgErr, rpmErr  error
		wantSys, wantNgx string
		warnings         []string
	}{
		"ubuntu: system and nginx from libssl3t64": {
			openssl: "3.0.13", nginx: "3.0.13", dpkg: dpkgSSL, rpmErr: rpmMissing,
			wantSys: "libssl3t64 3.0.13-0ubuntu3.6", wantNgx: "libssl3t64 3.0.13-0ubuntu3.6",
		},
		"ubuntu 20.04 with a self-built nginx": {
			openssl: "1.1.1f", nginx: "3.4.0", dpkg: dpkgSSL,
			wantSys: "libssl1.1 1.1.1f-1ubuntu2.24",
		},
		"config-files only package does not count": {
			openssl: "3.0.2", dpkg: dpkgSSL,
		},
		"rhel 8, fips suffix": {
			openssl: "1.1.1k-fips", nginx: "3.2.2", dpkgErr: dpkgMissing, rpm: rpmSSL,
			wantSys: "openssl-libs 1.1.1k-12.el8_9", wantNgx: "openssl3-libs 3.2.2-1.el8",
		},
		"no package manager": {openssl: "3.0.13", dpkgErr: dpkgMissing, rpmErr: rpmMissing},
		"dpkg without libssl": {
			openssl: "3.5.0", dpkgErr: errors.New("exit status 1: dpkg-query: no packages found matching libssl*"),
		},
		"dpkg fails": {
			openssl: "3.0.13", dpkgErr: errors.New("exit status 2: dpkg-query: error: parsing file '/var/lib/dpkg/status'"),
			warnings: []string{"openssl packages: exit status 2: dpkg-query: error: parsing file '/var/lib/dpkg/status'"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := New(fstest.MapFS{}, Options{Live: true})
			c.run = func(_ context.Context, bin string, _ ...string) ([]byte, error) {
				if bin == "dpkg-query" {
					return []byte(tt.dpkg), tt.dpkgErr
				}
				return []byte(tt.rpm), tt.rpmErr
			}
			var h Host
			if tt.openssl != "" {
				h.OpenSSL = &TLSLibrary{Name: "openssl", Version: tt.openssl}
			}
			if tt.nginx != "" {
				h.Nginx = &Nginx{Version: "1.24.0", TLS: TLSLibrary{Name: "openssl", Version: tt.nginx}}
			}
			c.readSSLPackages(context.Background(), &h)
			if h.OpenSSL != nil && h.OpenSSL.Package != tt.wantSys {
				t.Errorf("system package = %q, want %q", h.OpenSSL.Package, tt.wantSys)
			}
			if h.Nginx != nil && h.Nginx.TLS.Package != tt.wantNgx {
				t.Errorf("nginx package = %q, want %q", h.Nginx.TLS.Package, tt.wantNgx)
			}
			if !slices.Equal(h.Warnings, tt.warnings) {
				t.Errorf("warnings = %q, want %q", h.Warnings, tt.warnings)
			}
		})
	}
}

func TestReadSSLPackagesSkips(t *testing.T) {
	for name, h := range map[string]Host{
		"nothing reported": {},
		"libressl only":    {OpenSSL: &TLSLibrary{Name: "libressl", Version: "3.3.6"}},
		"boringssl nginx":  {Nginx: &Nginx{TLS: TLSLibrary{Name: "boringssl"}}},
	} {
		c := New(fstest.MapFS{}, Options{Live: true})
		c.run = func(_ context.Context, bin string, _ ...string) ([]byte, error) {
			t.Errorf("%s: ran %s", name, bin)
			return nil, nil
		}
		c.readSSLPackages(context.Background(), &h)
	}
}
