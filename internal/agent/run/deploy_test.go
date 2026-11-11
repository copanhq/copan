// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package run

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/copanhq/copan/internal/agent/collect"
	"github.com/copanhq/copan/internal/agent/discover"
)

// copyHost copies a fixture host into a writable temp dir.
func copyHost(t *testing.T, host string) string {
	t.Helper()
	dst := t.TempDir()
	if err := os.CopyFS(dst, os.DirFS(filepath.Join("..", "testdata", host))); err != nil {
		t.Fatal(err)
	}
	return dst
}

// touch rewrites a file with new content and a clearly newer mtime.
func touch(t *testing.T, p string, edit func(string) string) {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(edit(string(data))), 0o644); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Minute)
	os.Chtimes(p, later, later)
}

func TestInventoryDetectsDeploys(t *testing.T) {
	dir := copyHost(t, "web-django") // no symlinks, so os.CopyFS works
	inv := &Inventory{FS: os.DirFS(dir)}
	ctx := context.Background()

	if changed, _ := inv.Changed(ctx); changed {
		t.Fatal("changed before the first collection")
	}
	collectOK := func() discover.Result {
		t.Helper()
		res, err := inv.Collect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return res.(discover.Result)
	}
	collectOK()
	if changed, why := inv.Changed(ctx); changed {
		t.Fatalf("changed right after collecting: %s", why)
	}

	// A deploy upgrades Django: requirements.txt is portal's lock file.
	touch(t, filepath.Join(dir, "srv/portal/requirements.txt"), func(s string) string {
		return strings.Replace(s, "django==5.2.7", "django==5.2.8", 1)
	})
	changed, why := inv.Changed(ctx)
	if !changed || !strings.Contains(why, "/srv/portal") {
		t.Fatalf("changed=%v reason=%q, want the portal lock change", changed, why)
	}
	res := collectOK()
	for _, s := range res.Sites {
		if s.Path == "/srv/portal" && s.FrameworkVersion != "5.2.8" {
			t.Errorf("re-collected framework version = %q", s.FrameworkVersion)
		}
	}
	if changed, why := inv.Changed(ctx); changed {
		t.Fatalf("still changed after re-collecting: %s", why)
	}

	// A new site is enabled.
	touch(t, filepath.Join(dir, "etc/nginx/sites-enabled/new.example.com.conf"), func(string) string {
		return "server { listen 80; server_name new.example.com; root /srv/new; }\n"
	})
	if changed, why := inv.Changed(ctx); !changed || !strings.Contains(why, "nginx config changed") {
		t.Fatalf("changed=%v reason=%q, want nginx", changed, why)
	}
	collectOK()

	// A snippet edit (included by every site) counts too.
	touch(t, filepath.Join(dir, "etc/nginx/snippets/ssl-example.com.conf"), func(s string) string { return s + "\n# renewed\n" })
	if changed, _ := inv.Changed(ctx); !changed {
		t.Error("snippet edit not detected")
	}
	collectOK()

	// Unrelated files don't trigger anything.
	touch(t, filepath.Join(dir, "srv/portal/manage.py"), func(s string) string { return s + "\n" })
	if changed, why := inv.Changed(ctx); changed {
		t.Errorf("app code change must not trigger an inventory: %s", why)
	}
}

type fakeDetector struct {
	fakeCollector
	changed atomic.Bool
}

func (f *fakeDetector) CheckInterval() time.Duration { return time.Millisecond }
func (f *fakeDetector) Changed(context.Context) (bool, string) {
	return f.changed.Swap(false), "test deploy"
}

func TestAgentWatchTriggersCollection(t *testing.T) {
	d := &fakeDetector{fakeCollector: fakeCollector{name: "inventory", interval: time.Hour}}
	stop := start(t, &Agent{Collectors: []collect.Collector{d}, Queue: &fakeQueue{}})
	defer stop()
	waitFor(t, "first collection", func() bool { return d.calls.Load() == 1 })

	time.Sleep(10 * time.Millisecond)
	if d.calls.Load() != 1 {
		t.Fatal("collected again without a change")
	}
	d.changed.Store(true)
	waitFor(t, "collection after change", func() bool { return d.calls.Load() == 2 })
}
