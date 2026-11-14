// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package discover

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/copanhq/copan/internal/agent/config"
)

// denyFS behaves like a 0750 directory of another user: everything below
// deny fails with EACCES, deny itself can still be stat'ed.
type denyFS struct {
	fstest.MapFS
	deny string
}

func (f denyFS) blocked(name string) bool { return strings.HasPrefix(name, f.deny+"/") }

func (f denyFS) Open(name string) (fs.File, error) {
	if f.blocked(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return f.MapFS.Open(name)
}

func (f denyFS) Stat(name string) (fs.FileInfo, error) {
	if f.blocked(name) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrPermission}
	}
	return f.MapFS.Stat(name)
}

func (f denyFS) ReadFile(name string) ([]byte, error) {
	if f.blocked(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return f.MapFS.ReadFile(name)
}

func siteWarnings(res Result) []string {
	var got []string
	for _, s := range res.Sites {
		got = append(got, s.Warnings...)
	}
	return got
}

func TestDiscoverBlockedOverride(t *testing.T) {
	fsys := denyFS{deny: "home/ubuntu", MapFS: fstest.MapFS{
		"home/ubuntu/projects/front/next.config.ts":    {},
		"home/ubuntu/projects/front/package-lock.json": {Data: []byte(`{}`)},
	}}
	res, err := Discover(fsys, Options{Packages: true, Overrides: []config.Site{
		{Domain: "front.example.com", Path: "/home/ubuntu/projects/front", Stack: config.StackNextJS},
	}})
	if err != nil {
		t.Fatal(err)
	}
	// One actionable warning instead of "does not exist" plus one line per lock file.
	want := []string{"agent.yaml path /home/ubuntu/projects/front is not readable: " +
		"the agent cannot enter /home/ubuntu (permission denied); add a group that can read it with install.sh --groups, " +
		"or run setfacl -m u:copan:rx /home/ubuntu"}
	if got := siteWarnings(res); !slices.Equal(got, want) {
		t.Errorf("warnings:\n got %q\nwant %q", got, want)
	}
	if s := res.Sites[0]; s.Stack != config.StackNextJS || s.Path != "/home/ubuntu/projects/front" {
		t.Errorf("site = %+v", s)
	}
}

func TestDiscoverBlockedNginxRoot(t *testing.T) {
	fsys := denyFS{deny: "home/ubuntu", MapFS: fstest.MapFS{
		"etc/nginx/nginx.conf": {Data: []byte(`events {}
http {
    server {
        server_name blog.example.com;
        root /home/ubuntu/blog/public;
        location ~ \.php$ { fastcgi_pass unix:/run/php/php8.3-fpm.sock; }
    }
}
`)},
		"home/ubuntu/blog/artisan": {},
	}}
	res, err := Discover(fsys, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := siteWarnings(res)
	if len(got) == 0 || !strings.HasPrefix(got[0], "root /home/ubuntu/blog/public: the agent cannot enter /home/ubuntu") {
		t.Errorf("warnings = %q", got)
	}
}

// On a real filesystem the hint names the group to add.
func TestBlockedHintRealFS(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs unix permissions enforced (not root)")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home", "ubuntu")
	if err := os.MkdirAll(filepath.Join(home, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(home, 0o640); err != nil { // group r, no x: cannot be passed through
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(home, 0o755) })

	d := &discoverer{fsys: os.DirFS(root)}
	be, ok := d.access("/home/ubuntu/app").(*blockedError)
	if !ok {
		t.Fatalf("access = %v, want *blockedError", d.access("/home/ubuntu/app"))
	}
	if be.dir != "/home/ubuntu" || !be.known || !be.inner {
		t.Fatalf("blocked = %+v", be)
	}
	if h := be.hint(); !strings.Contains(h, "mode 0640, no group x") || !strings.Contains(h, "setfacl -m u:copan:x /home/ubuntu") {
		t.Errorf("hint = %q", h)
	}

	if err := os.Chmod(home, 0o750); err != nil {
		t.Fatal(err)
	}
	// Owner (us) can enter 0750: no longer blocked.
	if err := d.access("/home/ubuntu/app"); err != nil {
		t.Errorf("access after chmod 0750 = %v", err)
	}
}

func TestBlockedHintGroup(t *testing.T) {
	e := &blockedError{dir: "/home/ubuntu", mode: 0o750 | fs.ModeDir, group: "ubuntu", known: true, inner: true}
	want := "the agent cannot enter /home/ubuntu (group ubuntu, mode 0750); run install.sh again with --groups ubuntu, listing any groups it already has too"
	if h := e.hint(); h != want {
		t.Errorf("hint:\n got %q\nwant %q", h, want)
	}
	// The app dir itself needs r and x for the group.
	e = &blockedError{dir: "/srv/app", mode: 0o710 | fs.ModeDir, group: "deploy", known: true}
	if h := e.hint(); !strings.Contains(h, "setfacl -m u:copan:rx /srv/app") {
		t.Errorf("hint = %q", h)
	}
}
