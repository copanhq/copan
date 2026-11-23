// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package discover

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/copanhq/copan/internal/agent/config"
)

var update = flag.Bool("update", false, "rewrite golden files")

func fixture(t *testing.T, host string) *os.Root {
	t.Helper()
	r, err := os.OpenRoot(filepath.Join("..", "testdata", host))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func discoverHost(t *testing.T, host string, overrides ...config.Site) Result {
	t.Helper()
	res, err := Discover(fixture(t, host).FS(), Options{Overrides: overrides})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func site(t *testing.T, res Result, domain string, stack config.Stack) Site {
	t.Helper()
	for _, s := range res.Sites {
		if slices.Contains(s.Domains, domain) && s.Stack == stack {
			return s
		}
	}
	t.Fatalf("no %s site for %s; have %s", stack, domain, summary(res))
	return Site{}
}

func summary(res Result) string {
	var b strings.Builder
	for _, s := range res.Sites {
		fmt.Fprintf(&b, "\n  %s %s %s", strings.Join(s.Domains, ","), s.Stack, s.Path)
	}
	return b.String()
}

// TestDiscoverGolden pins the full result for every fixture host.
// Regenerate: go test ./internal/agent/discover -run Golden -update
// and review the diff against ../testdata/README.md.
func TestDiscoverGolden(t *testing.T) {
	confs, _ := filepath.Glob("../testdata/web-*/etc/nginx/nginx.conf")
	if len(confs) == 0 {
		t.Fatal("no fixtures")
	}
	for _, c := range confs {
		host := filepath.Base(filepath.Clean(filepath.Join(c, "../../..")))
		t.Run(host, func(t *testing.T) {
			got, err := json.MarshalIndent(discoverHost(t, host), "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, '\n')
			golden := filepath.Join("testdata", host+".golden.json")
			if *update {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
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

func TestDiscoverLaravel(t *testing.T) {
	res := discoverHost(t, "web-laravel")
	if len(res.Sites) != 4 {
		t.Fatalf("sites: %s", summary(res))
	}

	shop := site(t, res, "shop.example.com", config.StackLaravel)
	if shop.Path != "/var/www/shop" || shop.Runtime["php"] != "8.2" || len(shop.Warnings) != 0 {
		t.Errorf("shop = %+v", shop)
	}
	if !slices.Equal(shop.Domains, []string{"shop.example.com", "www.shop.example.com"}) {
		t.Errorf("shop domains = %v", shop.Domains)
	}

	crm := site(t, res, "crm.example.com", config.StackLaravel)
	if crm.Path != "/var/www/crm/current" || crm.Runtime["php"] != "7.4" {
		t.Errorf("crm = %+v (symlinked release dir, pool-specific socket via upstream)", crm)
	}

	legacy := site(t, res, "legacy.example.com", config.StackLaravel)
	if legacy.Runtime["php"] != "" || len(legacy.Warnings) != 1 || !strings.Contains(legacy.Warnings[0], "127.0.0.1:9000") {
		t.Errorf("legacy = %+v (TCP fpm: version unknown)", legacy)
	}

	blog := site(t, res, "blog.example.com", StackUnknown)
	if blog.Path != "" || blog.Runtime["php"] != "8.3" {
		t.Errorf("blog = %+v (variable root: path unknown, php from socket)", blog)
	}

	for _, s := range res.Sites {
		if slices.Contains(s.Domains, "promo2023.example.com") {
			t.Error("disabled site promo2023 reported")
		}
	}
}

func TestDiscoverDjango(t *testing.T) {
	res := discoverHost(t, "web-django")
	if len(res.Sites) != 3 {
		t.Fatalf("sites: %s", summary(res))
	}
	portal := site(t, res, "portal.example.com", config.StackDjango)
	if portal.Path != "/srv/portal" || portal.Runtime["python"] != "3.12.8" || len(portal.Warnings) != 0 {
		t.Errorf("portal = %+v", portal)
	}
	if !slices.Contains(portal.Backends, Backend{Kind: "proxy", Addr: "unix:/run/gunicorn/portal.sock"}) {
		t.Errorf("portal backends = %v", portal.Backends)
	}
	docs := site(t, res, "docs.example.com", config.StackDjango)
	if docs.Path != "/home/docs/app" || docs.Runtime["python"] != "3.11.2" {
		t.Errorf("docs = %+v", docs)
	}
	api := site(t, res, "api.example.com", StackUnknown)
	if api.Path != "" || len(api.Backends) != 2 {
		t.Errorf("api = %+v", api)
	}
	if !slices.ContainsFunc(api.Warnings, func(w string) bool { return strings.Contains(w, "/var/www/api/static/") }) {
		t.Errorf("api warnings should explain the unresolved alias: %q", api.Warnings)
	}

	// The override points at the real code dir; stack and python come from it.
	res = discoverHost(t, "web-django", config.Site{Domain: "api.example.com", Path: "/opt/api/app"})
	api = site(t, res, "api.example.com", config.StackDjango)
	if api.Path != "/opt/api/app" || api.Runtime["python"] != "3.11.2" || api.Source != SourceNginxConfig || len(api.Warnings) != 0 {
		t.Errorf("api with override = %+v", api)
	}
}

func TestDiscoverNext(t *testing.T) {
	res := discoverHost(t, "web-next")
	if len(res.Sites) != 3 {
		t.Fatalf("sites: %s", summary(res))
	}
	app := site(t, res, "app.example.com", config.StackNextJS)
	if app.Path != "/var/www/app-front" || !slices.Contains(app.Backends, Backend{Kind: "proxy", Addr: "127.0.0.1:3000"}) {
		t.Errorf("app = %+v", app)
	}
	mkt := site(t, res, "example.com", config.StackNextJS)
	if mkt.Path != "/var/www/marketing" || slices.Contains(mkt.Domains, "www.example.com") {
		t.Errorf("example.com = %+v (default_server is a real site; www is a redirect)", mkt)
	}
	if app.Runtime["node"] != "20.18.1" {
		t.Errorf("app node = %q, want 20.18.1 from pm2 app-front (npm start)", app.Runtime["node"])
	}
	// proxy_pass http://127.0.0.1:3100 → uid 1001 listens (proc/net/tcp) →
	// /home/deploy/.pm2/dump.pm2 app "landing" with PORT 3100 → /opt/landing.
	landing := site(t, res, "landing.example.com", config.StackNextJS)
	if !slices.Equal(landing.Domains, []string{"landing.example.com", "promo.example.com"}) ||
		landing.Path != "/opt/landing" || landing.Runtime["node"] != "18.20.4" || landing.Source != SourceNginx || len(landing.Warnings) != 0 {
		t.Errorf("landing = %+v", landing)
	}

	res = discoverHost(t, "web-next", config.Site{
		Domain:    "landing.example.com",
		Path:      "/opt/landing",
		HealthURL: "http://127.0.0.1:3100/api/_health",
		Runtime:   map[string]string{"node": "22.11"},
	})
	landing = site(t, res, "landing.example.com", config.StackNextJS)
	if landing.Path != "/opt/landing" || landing.Runtime["node"] != "22.11" || landing.HealthURL == "" || len(landing.Warnings) != 0 {
		t.Errorf("landing with override = %+v", landing)
	}
}

func TestDiscoverMixed(t *testing.T) {
	res := discoverHost(t, "web-mixed")
	if len(res.Sites) != 4 {
		t.Fatalf("sites: %s", summary(res))
	}

	// One server block, two apps.
	backend := site(t, res, "market.example.com", config.StackLaravel)
	if backend.Path != "/var/www/market-backend" || backend.Runtime["php"] != "8.4" {
		t.Errorf("market laravel = %+v", backend)
	}
	front := site(t, res, "market.example.com", StackUnknown)
	if !slices.Equal(front.Backends, []Backend{{Kind: "proxy", Addr: "127.0.0.1:3001"}}) {
		t.Errorf("market front = %+v", front)
	}

	tenants := site(t, res, "tenants.example.com", config.StackLaravel)
	if tenants.Path != "/var/www/saas/current" || tenants.Runtime["php"] != "8.3" {
		t.Errorf("tenants = %+v", tenants)
	}
	wantPat := []string{"*.tenants.example.com", `~^(?<tenant>[a-z0-9-]{3,32})\.saas\.example\.com$`}
	if !slices.Equal(tenants.Patterns, wantPat) {
		t.Errorf("tenants patterns = %q", tenants.Patterns)
	}

	// The override picks the path-less app, not the Laravel one with the same domain.
	res = discoverHost(t, "web-mixed", config.Site{Domain: "market.example.com", Path: "/var/www/market-frontend"})
	front = site(t, res, "market.example.com", config.StackNextJS)
	if front.Path != "/var/www/market-frontend" || len(front.Backends) != 1 {
		t.Errorf("market front with override = %+v", front)
	}
	site(t, res, "market.example.com", config.StackLaravel) // untouched
}

func TestDiscoverOverrides(t *testing.T) {
	fsys := fstest.MapFS{
		"srv/app/manage.py":       {},
		"srv/next/next.config.js": {},
	}
	t.Run("config-only site without nginx", func(t *testing.T) {
		res, err := Discover(fsys, Options{Overrides: []config.Site{{Domain: "a.example.com", Path: "/srv/app"}}})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "nginx discovery skipped") {
			t.Errorf("warnings = %q", res.Warnings)
		}
		if len(res.Sites) != 1 || res.Sites[0].Stack != config.StackDjango || res.Sites[0].Source != SourceConfig {
			t.Errorf("sites = %+v", res.Sites)
		}
		// Python version unknown: no venv in the MapFS.
		if w := res.Sites[0].Warnings; len(w) != 1 || !strings.HasPrefix(w[0], "Python version unknown") {
			t.Errorf("site warnings = %q", w)
		}
	})
	t.Run("stack mismatch and missing path", func(t *testing.T) {
		res, _ := Discover(fsys, Options{Overrides: []config.Site{
			{Domain: "b.example.com", Path: "/srv/next", Stack: config.StackDjango},
			{Domain: "c.example.com", Path: "/srv/missing", Stack: config.StackLaravel},
		}})
		var got []string
		for _, s := range res.Sites {
			got = append(got, s.Warnings...)
		}
		want := []string{
			"agent.yaml says stack django, but /srv/next looks like nextjs",
			"Python version unknown: no venv/, .venv/ or env/ with pyvenv.cfg in /srv/next",
			"agent.yaml path /srv/missing does not exist",
		}
		if !slices.Equal(got, want) {
			t.Errorf("warnings:\n got %q\nwant %q", got, want)
		}
	})
}

func TestSplitNames(t *testing.T) {
	d, p := splitNames([]string{"Shop.Example.com", "_", "", ".example.org", "*.x.example.com", "www.example.*", `~^(?<T>\D+)\.example$`, "shop.example.com"})
	if !slices.Equal(d, []string{"shop.example.com", "example.org"}) {
		t.Errorf("domains = %q", d)
	}
	if !slices.Equal(p, []string{"*.example.org", "*.x.example.com", "www.example.*", `~^(?<T>\D+)\.example$`}) {
		t.Errorf("patterns = %q", p)
	}
}

func TestPythonVersion(t *testing.T) {
	for cfg, want := range map[string]string{
		"home = /usr/bin\nversion = 3.11.2\n":            "3.11.2",
		"version_info = 3.12.8\nuv = 0.9.5\n":            "3.12.8",
		"version_info = 3.11.2.final.0\nvirtualenv = 20": "3.11.2",
		"home = /usr/bin\n":                              "",
	} {
		d := &discoverer{fsys: fstest.MapFS{"app/venv/pyvenv.cfg": {Data: []byte(cfg)}}}
		if got, _ := d.pythonVersion("/app"); got != want {
			t.Errorf("%q: got %q, want %q", cfg, got, want)
		}
	}
}

func TestDiscoverPackages(t *testing.T) {
	want := map[string][]struct {
		domain    string
		stack     config.Stack
		framework string
		lockFiles int
	}{
		"web-laravel": {
			{"shop.example.com", config.StackLaravel, "11.31.0", 2}, // composer.lock + Vite package-lock.json
			{"crm.example.com", config.StackLaravel, "8.83.27", 1},  // read through the current -> releases/N symlink
			{"legacy.example.com", config.StackLaravel, "6.20.44", 1},
			{"blog.example.com", StackUnknown, "", 0}, // path unknown: nothing to read
		},
		"web-django": {
			{"portal.example.com", config.StackDjango, "5.2.7", 1},
			{"docs.example.com", config.StackDjango, "4.2.25", 1},
		},
		"web-next": {
			{"app.example.com", config.StackNextJS, "15.5.4", 1},
			{"example.com", config.StackNextJS, "14.2.33", 1},
		},
		"web-mixed": {
			{"market.example.com", config.StackLaravel, "12.36.1", 1},
			{"tenants.example.com", config.StackLaravel, "11.9.2", 1},
			{"oldapi.example.com", config.StackLaravel, "9.52.16", 1},
		},
	}
	for host, sites := range want {
		res, err := Discover(fixture(t, host).FS(), Options{Packages: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range sites {
			s := site(t, res, w.domain, w.stack)
			if s.FrameworkVersion != w.framework || len(s.LockFiles) != w.lockFiles {
				t.Errorf("%s %s: framework %q (want %q), lock files %v", host, w.domain, s.FrameworkVersion, w.framework, s.LockFiles)
			}
			if w.lockFiles > 0 && (!strings.HasPrefix(s.LockHash, "sha256:") || len(s.Packages) == 0) {
				t.Errorf("%s %s: hash %q, %d packages", host, w.domain, s.LockHash, len(s.Packages))
			}
		}
	}

	// Override path + packages: the landing page's EOL Next.js 12 from a v1 lock.
	res, _ := Discover(fixture(t, "web-next").FS(), Options{Packages: true, Overrides: []config.Site{{Domain: "landing.example.com", Path: "/opt/landing"}}})
	if s := site(t, res, "landing.example.com", config.StackNextJS); s.FrameworkVersion != "12.3.4" {
		t.Errorf("landing framework = %q", s.FrameworkVersion)
	}

	// Without Packages nothing is read.
	res, _ = Discover(fixture(t, "web-laravel").FS(), Options{})
	if s := site(t, res, "shop.example.com", config.StackLaravel); s.LockHash != "" || s.Packages != nil {
		t.Errorf("packages read without Options.Packages: %+v", s)
	}
}

func TestDiscoverPackagesWarnings(t *testing.T) {
	fsys := fstest.MapFS{
		"srv/nolock/artisan":        {},
		"srv/nolock/composer.json":  {Data: []byte(`{}`)},
		"srv/nofw/manage.py":        {},
		"srv/nofw/requirements.txt": {Data: []byte("gunicorn==23.0.0\n")},
	}
	res, err := Discover(fsys, Options{Packages: true, Overrides: []config.Site{
		{Domain: "a.example.com", Path: "/srv/nolock"},
		{Domain: "b.example.com", Path: "/srv/nofw", Runtime: map[string]string{"python": "3.12"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range res.Sites {
		got = append(got, s.Warnings...)
	}
	want := []string{
		"no lock file in /srv/nolock; packages and framework version unknown",
		"django not found in /srv/nofw/requirements.txt",
	}
	if !slices.Equal(got, want) {
		t.Errorf("warnings:\n got %q\nwant %q", got, want)
	}
}
