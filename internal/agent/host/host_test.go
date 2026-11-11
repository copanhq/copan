// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func fixture(t *testing.T, host string) *Collector {
	t.Helper()
	r, err := os.OpenRoot(filepath.Join("..", "testdata", host))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return New(r.FS(), Options{})
}

func TestHostFixtures(t *testing.T) {
	tests := map[string]struct {
		hostname, machineID, tz string
		os                      OS
		reboot                  bool
	}{
		"web-laravel": {"web-laravel-01", "3f6b1c2e9a8d4e7f8b0c1d2e3f4a5b6c", "Asia/Ashgabat",
			OS{"ubuntu", "22.04", "Ubuntu 22.04.5 LTS", "jammy"}, true},
		"web-django": {"web-django-01", "9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d", "Etc/UTC", // machine-id from /var/lib/dbus
			OS{"debian", "12", "Debian GNU/Linux 12 (bookworm)", "bookworm"}, false},
		"web-next": {"web-next-01", "5c4b3a2918f7e6d5c4b3a2918f7e6d5c", "Europe/Istanbul", // os-release and localtime are symlinks
			OS{"ubuntu", "24.04", "Ubuntu 24.04.3 LTS", "noble"}, false},
		"web-mixed": {"web-mixed-01", "7e6d5c4b3a2918f7e6d5c4b3a2918f7e", "Asia/Ashgabat",
			OS{"ubuntu", "20.04", "Ubuntu 20.04.6 LTS", "focal"}, false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			h, err := fixture(t, name).Host(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if h.Hostname != tt.hostname || h.MachineID != tt.machineID || h.Timezone != tt.tz || h.OS != tt.os || h.RebootRequired != tt.reboot {
				t.Errorf("got %+v", h)
			}
			if len(h.Warnings) != 0 || h.Kernel != "" || len(h.Services) != 0 {
				t.Errorf("files-only collector touched the live system: %+v", h)
			}
		})
	}

	h, _ := fixture(t, "web-laravel").Host(context.Background())
	if !slices.Equal(h.RebootPackages, []string{"linux-image-5.15.0-126-generic", "linux-base"}) {
		t.Errorf("reboot packages = %q", h.RebootPackages)
	}
}

func TestParseOSRelease(t *testing.T) {
	got := parseOSRelease([]byte("# comment\nNAME='Rocky Linux'\nVERSION=\"9.4 (Blue Onyx)\"\nID=\"rocky\"\nVERSION_ID=\"9.4\"\nX=\"say \\\"hi\\\"\"\n"))
	want := OS{ID: "rocky", VersionID: "9.4", PrettyName: "Rocky Linux 9.4 (Blue Onyx)"} // no PRETTY_NAME: built from NAME + VERSION
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestServices(t *testing.T) {
	list, _ := os.ReadFile("testdata/systemctl-list-units.txt")
	show, _ := os.ReadFile("testdata/systemctl-show.txt")
	var calls []string
	c := New(fstest.MapFS{}, Options{})
	c.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if args[0] == "list-units" {
			return list, nil
		}
		return show, nil
	}
	var h Host
	c.readServices(context.Background(), &h)

	var got []string
	for _, s := range h.Services {
		got = append(got, fmt.Sprintf("%s %s/%s %d", s.Unit, s.Active, s.Sub, s.Restarts))
	}
	want := []string{
		"cron.service active/running 0",
		"gunicorn-portal.service activating/auto-restart 17",
		"nginx.service active/running 0",
		"php7.4-fpm.service failed/failed 5",
		"php8.2-fpm.service active/running 0",
		"php8.3-fpm.service inactive/dead 0",
		"pm2-www-data.service active/running 1",
		"postgresql.service active/exited 0",
		"postgresql@16-main.service active/running 0",
		"redis-server.service active/running 0",
		"supervisor.service active/running 0",
	}
	if !slices.Equal(got, want) {
		t.Errorf("services:\n got %q\nwant %q", got, want)
	}
	// One list call, then one show call for exactly the watched units (mariadb is not-found).
	if len(calls) != 2 || !strings.HasPrefix(calls[1], "systemctl show --property=Id,ActiveState,SubState,NRestarts -- cron.service gunicorn-portal.service") ||
		strings.Contains(calls[1], "mariadb") || strings.Contains(calls[1], "ssh.service") {
		t.Errorf("calls = %q", calls)
	}
}

func TestServicesErrors(t *testing.T) {
	for name, tt := range map[string]struct {
		err  error
		want string
	}{
		"no systemctl": {&exec.Error{Name: "systemctl", Err: exec.ErrNotFound}, "systemctl not found; services not checked"},
		"failure":      {errors.New("exit status 1: System has not been booted with systemd"), "systemctl list-units: exit status 1: System has not been booted with systemd"},
	} {
		t.Run(name, func(t *testing.T) {
			c := New(fstest.MapFS{}, Options{})
			c.run = func(context.Context, string, ...string) ([]byte, error) { return nil, tt.err }
			var h Host
			c.readServices(context.Background(), &h)
			if len(h.Services) != 0 || !slices.Equal(h.Warnings, []string{tt.want}) {
				t.Errorf("services=%v warnings=%q", h.Services, h.Warnings)
			}
		})
	}
}

func TestServicesWatchIgnore(t *testing.T) {
	list, _ := os.ReadFile("testdata/systemctl-list-units.txt")
	c := New(fstest.MapFS{}, Options{
		Watch:  []string{"ssh.service", "apparmor.service"},                   // extra units
		Ignore: []string{"php7.4-fpm.service", "postgresql*", "cron.service"}, // ignore beats defaults and extras
	})
	var got []string
	for _, s := range parseListUnits(list, c.watched) {
		got = append(got, s.Unit)
	}
	want := []string{
		"apparmor.service", "gunicorn-portal.service", "nginx.service", "php8.2-fpm.service", "php8.3-fpm.service",
		"pm2-www-data.service", "redis-server.service", "ssh.service", "supervisor.service",
	}
	if !slices.Equal(got, want) {
		t.Errorf("units:\n got %q\nwant %q", got, want)
	}
	if slices.Contains(DefaultServices, "ssh.service") {
		t.Error("Options.Watch mutated DefaultServices")
	}
}

// TestLiveSmoke runs against the machine the tests run on (a dev Mac or Linux
// CI): it only checks that the live readers produce something sane.
func TestLiveSmoke(t *testing.T) {
	if testing.Short() {
		t.Skip("live system")
	}
	h, err := New(os.DirFS("/"), Options{Live: true}).Host(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if h.Hostname == "" || h.OS.ID == "" || h.Kernel == "" || h.CPU.Threads == 0 || h.MemTotal == 0 || len(h.Mounts) == 0 {
		t.Errorf("incomplete: %+v", h)
	}
	for _, m := range h.Mounts {
		if m.Total == 0 {
			t.Errorf("mount %s has no size", m.Path)
		}
	}
	t.Logf("%s %s %s/%s cpu=%d mem=%d mounts=%d addrs=%v services=%d warnings=%q",
		h.Hostname, h.OS.PrettyName, h.Kernel, h.Arch, h.CPU.Threads, h.MemTotal, len(h.Mounts), h.Addrs, len(h.Services), h.Warnings)
}
