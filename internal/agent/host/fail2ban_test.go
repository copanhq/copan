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

func TestParseFail2banVersion(t *testing.T) {
	for out, want := range map[string]string{
		"Fail2Ban v1.0.2\n\nCopyright (c) 2004-2008 Cyril Jaquier, 2008- Fail2Ban Contributors\n": "1.0.2",
		"Fail2Ban v0.11.2\n": "0.11.2",
		"Fail2Ban v0.9.3\n":  "0.9.3",
		"1.1.0\n":            "1.1.0",
		"1.1.1.dev1\n":       "1.1.1.dev1",
		"usage: whatever\n":  "",
	} {
		if got := parseFail2banVersion([]byte(out)); got != want {
			t.Errorf("parseFail2banVersion(%q) = %q, want %q", out, got, want)
		}
	}
}

// Debian/Ubuntu package: jail.conf disables everything, defaults-debian.conf enables sshd.
func debianFail2banFS() fstest.MapFS {
	return fstest.MapFS{
		"etc/fail2ban/jail.conf": {Data: []byte(`
[INCLUDES]
before = paths-debian.conf

[DEFAULT]
# "enabled" enables the jails.
enabled = false
bantime  = 10m

[sshd]
port    = ssh
logpath = %(sshd_log)s
backend = %(sshd_backend)s

[nginx-http-auth]
port    = http,https
logpath = %(nginx_error_log)s

[recidive]
logpath  = /var/log/fail2ban.log
`)},
		"etc/fail2ban/jail.d/defaults-debian.conf": {Data: []byte("[sshd]\nenabled = true\n")},
	}
}

func TestFail2banJails(t *testing.T) {
	for name, tt := range map[string]struct {
		fsys  fstest.MapFS
		jails []string
		found bool
	}{
		"debian default": {fsys: debianFail2banFS(), jails: []string{"sshd"}, found: true},
		"jail.local overrides jail.d/*.conf": {
			fsys: with(debianFail2banFS(), map[string]string{
				"etc/fail2ban/jail.local": "[sshd]\nEnabled: no ; off for now\n\n[nginx-http-auth]\nenabled = true  # ok\n",
			}),
			jails: []string{"nginx-http-auth"}, found: true,
		},
		"jail.d/*.local wins over jail.local": {
			fsys: with(debianFail2banFS(), map[string]string{
				"etc/fail2ban/jail.local":         "[recidive]\nenabled = true\n",
				"etc/fail2ban/jail.d/zz.local":    "[recidive]\nenabled = false\n",
				"etc/fail2ban/jail.d/custom.conf": "[wordpress]\nenabled = true\nfilter = wordpress\n  logpath = /var/log/nginx/access.log\n  enabled = false\n",
			}),
			jails: []string{"sshd", "wordpress"}, found: true,
		},
		"DEFAULT enabled = true enables every jail without its own setting": {
			fsys: with(debianFail2banFS(), map[string]string{
				"etc/fail2ban/jail.local": "[DEFAULT]\nenabled = true\n[recidive]\nenabled =\n",
			}),
			jails: []string{"nginx-http-auth", "sshd"}, found: true,
		},
		"no fail2ban":           {fsys: fstest.MapFS{}, jails: []string{}},
		"only jail.d, no main":  {fsys: fstest.MapFS{"etc/fail2ban/jail.d/x.conf": {Data: []byte("[sshd]\nenabled=1\n")}}, jails: []string{"sshd"}},
		"jail.local alone":      {fsys: fstest.MapFS{"etc/fail2ban/jail.local": {Data: []byte("[sshd]\nenabled = on\n")}}, jails: []string{"sshd"}, found: true},
		"section without jails": {fsys: fstest.MapFS{"etc/fail2ban/jail.local": {Data: []byte("[DEFAULT]\nbantime = 1h\n")}}, jails: []string{}, found: true},
	} {
		t.Run(name, func(t *testing.T) {
			jails, found, err := New(tt.fsys, Options{}).fail2banJails()
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(jails, tt.jails) || found != tt.found {
				t.Errorf("jails, found = %q, %v; want %q, %v", jails, found, tt.jails, tt.found)
			}
		})
	}
}

func with(fsys fstest.MapFS, files map[string]string) fstest.MapFS {
	for k, v := range files {
		fsys[k] = &fstest.MapFile{Data: []byte(v)}
	}
	return fsys
}

func TestReadFail2ban(t *testing.T) {
	notFound := &exec.Error{Name: "fail2ban-client", Err: exec.ErrNotFound}
	const active = "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n"
	for name, tt := range map[string]struct {
		fsys       fstest.MapFS
		live       bool
		version    string
		versionErr error
		show       string
		showErr    error
		want       *Fail2ban
		on         bool
		warnings   []string
	}{
		"debian, running": {
			fsys: debianFail2banFS(), live: true, version: "Fail2Ban v1.0.2\n\nCopyright...\n", show: active,
			want: &Fail2ban{Version: "1.0.2", Active: "active", UnitFileState: "enabled", Jails: []string{"sshd"}}, on: true,
		},
		"stopped and disabled": {
			fsys: debianFail2banFS(), live: true, version: "Fail2Ban v0.11.2\n",
			show: "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n",
			want: &Fail2ban{Version: "0.11.2", Active: "inactive", UnitFileState: "disabled", Jails: []string{"sshd"}},
		},
		"running without jails": {
			fsys: fstest.MapFS{"etc/fail2ban/jail.conf": {Data: []byte("[DEFAULT]\nenabled = false\n[sshd]\nport = ssh\n")}},
			live: true, version: "Fail2Ban v1.1.0\n", show: active,
			want: &Fail2ban{Version: "1.1.0", Active: "active", UnitFileState: "enabled", Jails: []string{}},
		},
		"not installed": {
			fsys: fstest.MapFS{}, live: true, versionErr: notFound,
			show: "LoadState=not-found\nActiveState=inactive\nUnitFileState=\n",
		},
		"config left after removal": {
			fsys: debianFail2banFS(), live: true, versionErr: notFound,
			show: "LoadState=not-found\nActiveState=inactive\nUnitFileState=\n",
			want: &Fail2ban{Jails: []string{"sshd"}},
		},
		"client fails": {
			fsys: fstest.MapFS{}, live: true, versionErr: errors.New("exit status 1: ModuleNotFoundError: No module named 'fail2ban'"),
			show:     active,
			want:     &Fail2ban{Active: "active", UnitFileState: "enabled", Jails: []string{}},
			warnings: []string{"fail2ban-client --version: exit status 1: ModuleNotFoundError: No module named 'fail2ban'"},
		},
		"no systemd": {
			fsys: debianFail2banFS(), live: true, version: "Fail2Ban v1.0.2\n", showErr: &exec.Error{Name: "systemctl", Err: exec.ErrNotFound},
			want: &Fail2ban{Version: "1.0.2", Jails: []string{"sshd"}},
		},
		"scan --root: config only": {
			fsys: debianFail2banFS(),
			want: &Fail2ban{Jails: []string{"sshd"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := New(tt.fsys, Options{Live: tt.live})
			var calls []string
			c.run = func(_ context.Context, bin string, _ ...string) ([]byte, error) {
				calls = append(calls, bin)
				switch bin {
				case "fail2ban-client":
					return []byte(tt.version), tt.versionErr
				case "systemctl":
					return []byte(tt.show), tt.showErr
				}
				t.Fatalf("unexpected command %s", bin)
				return nil, nil
			}
			var h Host
			c.readFail2ban(context.Background(), &h)
			switch {
			case tt.want == nil && h.Fail2ban != nil:
				t.Errorf("fail2ban = %+v, want nil", *h.Fail2ban)
			case tt.want != nil && h.Fail2ban == nil:
				t.Errorf("fail2ban = nil, want %+v", *tt.want)
			case tt.want != nil:
				g := *h.Fail2ban
				if g.Version != tt.want.Version || g.Active != tt.want.Active || g.UnitFileState != tt.want.UnitFileState || !slices.Equal(g.Jails, tt.want.Jails) {
					t.Errorf("fail2ban = %+v, want %+v", g, *tt.want)
				}
				if g.On() != tt.on {
					t.Errorf("On() = %v, want %v", g.On(), tt.on)
				}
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
