// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package lockfile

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
)

var update = flag.Bool("update", false, "rewrite golden files")

func mapFS(files map[string]string) fstest.MapFS {
	m := fstest.MapFS{}
	for name, data := range files {
		m[strings.TrimPrefix(name, "/")] = &fstest.MapFile{Data: []byte(data)}
	}
	return m
}

// short renders packages as "name@version" with +direct / +dev markers.
func short(pkgs []Package) []string {
	out := make([]string, len(pkgs))
	for i, p := range pkgs {
		s := p.Name + "@" + p.Version
		if p.Direct {
			s += " +direct"
		}
		if p.Dev {
			s += " +dev"
		}
		out[i] = s
	}
	return out
}

func check(t *testing.T, res Result, wantPkgs, wantWarns []string) {
	t.Helper()
	if got := short(res.Packages); !slices.Equal(got, wantPkgs) {
		t.Errorf("packages:\n got %q\nwant %q", got, wantPkgs)
	}
	if !slices.Equal(res.Warnings, wantWarns) {
		t.Errorf("warnings:\n got %q\nwant %q", res.Warnings, wantWarns)
	}
}

func TestPURL(t *testing.T) {
	tests := []struct {
		eco           Ecosystem
		name, version string
		want          string
	}{
		{Composer, "laravel/framework", "11.31.0", "pkg:composer/laravel/framework@11.31.0"},
		{Composer, "example/internal-sdk", "dev-main", "pkg:composer/example/internal-sdk@dev-main"},
		{NPM, "next", "15.5.4", "pkg:npm/next@15.5.4"},
		{NPM, "@next/env", "15.5.4", "pkg:npm/%40next/env@15.5.4"},
		{NPM, "esbuild", "0.21.5+build.1", "pkg:npm/esbuild@0.21.5%2Bbuild.1"},
		{PyPI, "django", "5.2.7", "pkg:pypi/django@5.2.7"},
		{PyPI, "typing-extensions", "4.15.0", "pkg:pypi/typing-extensions@4.15.0"},
		{NPM, "next", "", "pkg:npm/next"},
	}
	for _, tt := range tests {
		if got := PURL(tt.eco, tt.name, tt.version); got != tt.want {
			t.Errorf("PURL(%s, %s, %s) = %s, want %s", tt.eco, tt.name, tt.version, got, tt.want)
		}
	}
}

func TestComposer(t *testing.T) {
	res := Scan(mapFS(map[string]string{
		"/app/composer.json": `{"require": {"php": "^8.2", "Laravel/Framework": "^11.0", "example/sdk": "dev-main"}, "require-dev": {"phpunit/phpunit": "^11"}}`,
		"/app/composer.lock": `{
			"packages": [
				{"name": "laravel/framework", "version": "v11.31.0", "type": "library"},
				{"name": "symfony/http-kernel", "version": "v7.1.8"},
				{"name": "example/sdk", "version": "dev-main"},
				{"name": "vendor/vless", "version": "version-2"}
			],
			"packages-dev": [{"name": "phpunit/phpunit", "version": "11.4.3"}]
		}`,
	}), "/app")
	check(t, res, []string{
		"example/sdk@dev-main +direct",
		"laravel/framework@11.31.0 +direct",
		"phpunit/phpunit@11.4.3 +direct +dev",
		"symfony/http-kernel@7.1.8",
		"vendor/vless@version-2",
	}, []string{})
	if !slices.Equal(res.Files, []string{"/app/composer.lock"}) || !strings.HasPrefix(res.Hash, "sha256:") {
		t.Errorf("files=%v hash=%q", res.Files, res.Hash)
	}
}

func TestComposerNoManifestNullDev(t *testing.T) {
	res := Scan(mapFS(map[string]string{
		"/app/composer.lock": `{"packages": [{"name": "laravel/framework", "version": "v6.20.44"}], "packages-dev": null}`,
	}), "/app")
	check(t, res, []string{"laravel/framework@6.20.44"},
		[]string{"composer.lock: composer.json missing, direct dependencies unknown"})
}

func TestNPMv3(t *testing.T) {
	res := Scan(mapFS(map[string]string{
		"/app/package.json": `{"dependencies": {"next": "15.5.4", "@next/env": "15.5.4", "my-alias": "npm:left-pad@1.3.0"}, "devDependencies": {"typescript": "^5"}}`,
		"/app/package-lock.json": `{
			"lockfileVersion": 3,
			"packages": {
				"": {"name": "app", "dependencies": {"next": "15.5.4"}},
				"node_modules/next": {"version": "15.5.4"},
				"node_modules/@next/env": {"version": "15.5.4"},
				"node_modules/next/node_modules/postcss": {"version": "8.4.31"},
				"node_modules/postcss": {"version": "8.5.6", "dev": true},
				"node_modules/typescript": {"version": "5.9.3", "dev": true},
				"node_modules/fsevents": {"version": "2.3.3", "devOptional": true},
				"node_modules/my-alias": {"name": "left-pad", "version": "1.3.0"},
				"node_modules/a/node_modules/next": {"version": "15.5.4", "dev": true},
				"node_modules/local-lib": {"resolved": "packages/local-lib", "link": true},
				"packages/local-lib": {"name": "local-lib", "version": "0.0.1"},
				"node_modules/from-git": {"version": "git+ssh://git@github.com/example/x.git#abc"}
			}
		}`,
	}), "/app")
	check(t, res, []string{
		"@next/env@15.5.4 +direct",
		"fsevents@2.3.3 +dev",
		"left-pad@1.3.0 +direct",
		"next@15.5.4 +direct", // nested dev copy merged: still direct, not dev
		"postcss@8.4.31",
		"postcss@8.5.6 +dev",
		"typescript@5.9.3 +direct +dev",
	}, []string{})
}

func TestNPMv1(t *testing.T) {
	res := Scan(mapFS(map[string]string{
		"/app/package.json": `{"dependencies": {"next": "12.3.4"}, "devDependencies": {"eslint": "^8"}}`,
		"/app/package-lock.json": `{
			"lockfileVersion": 1,
			"dependencies": {
				"next": {"version": "12.3.4", "dependencies": {"postcss": {"version": "8.4.14"}}},
				"postcss": {"version": "8.4.31", "dev": true},
				"eslint": {"version": "8.57.1", "dev": true},
				"string-width-cjs": {"version": "npm:string-width@4.2.3", "dev": true},
				"local": {"version": "file:../local"}
			}
		}`,
	}), "/app")
	check(t, res, []string{
		"eslint@8.57.1 +direct +dev",
		"next@12.3.4 +direct",
		"postcss@8.4.14",
		"postcss@8.4.31 +dev",
		"string-width@4.2.3 +dev",
	}, []string{})
}

func TestNPMNoPackageJSON(t *testing.T) {
	res := Scan(mapFS(map[string]string{
		"/app/package-lock.json": `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"next": "15"}}, "node_modules/next": {"version": "15.5.4"}, "node_modules/react": {"version": "19.1.1"}}}`,
	}), "/app")
	check(t, res, []string{"next@15.5.4 +direct", "react@19.1.1"}, []string{})
}

func TestRequirementsCompiled(t *testing.T) {
	res := Scan(mapFS(map[string]string{"/app/requirements.txt": `#
#    pip-compile requirements.in
#
asgiref==3.10.0
    # via django
django==5.2.7
    # via
    #   -r requirements.in
    #   djangorestframework
psycopg[binary]==3.2.10 \
    --hash=sha256:aaaa \
    --hash=sha256:bbbb
    # via -r requirements.in
typing_extensions==4.15.0 ; python_version < "3.13"
    # via psycopg
# viable comment unrelated to the previous line
Zope.Interface==7.2
    # via -r requirements/base.in
`}), "/app")
	check(t, res, []string{
		"asgiref@3.10.0",
		"django@5.2.7 +direct",
		"psycopg@3.2.10 +direct",
		"typing-extensions@4.15.0",
		"zope-interface@7.2 +direct",
	}, []string{})
}

func TestRequirementsHandWritten(t *testing.T) {
	res := Scan(mapFS(map[string]string{"/app/requirements.txt": `--index-url https://pypi.org/simple
-r base.txt
Django==4.2.25  # LTS
bleach[css]==6.2.0 \
    --hash=sha256:117d
-e git+https://github.com/example/theme.git#egg=theme
theme @ https://example.com/theme-1.0.tar.gz
whitenoise>=6.0
requests===2.32.5
`}), "/app")
	check(t, res, []string{
		"bleach@6.2.0 +direct",
		"django@4.2.25 +direct",
		"requests@2.32.5 +direct",
	}, []string{
		"requirements.txt: line 2: -r not followed",
		"requirements.txt: line 6: editable/VCS/URL requirement skipped: -e git+https://github.com/example/theme.git#egg=theme",
		"requirements.txt: line 7: editable/VCS/URL requirement skipped: theme @ https://example.com/theme-1.0.tar.gz",
		"requirements.txt: line 8: not pinned with ==, skipped: whitenoise>=6.0",
	})
}

func TestScanMixedAndUnsupported(t *testing.T) {
	fsys := mapFS(map[string]string{
		"/app/composer.lock":        `{"packages": [{"name": "laravel/framework", "version": "v12.0.1"}]}`,
		"/app/composer.json":        `{"require": {"laravel/framework": "^12"}}`,
		"/app/package-lock.json":    `{"lockfileVersion": 3, "packages": {"node_modules/vite": {"version": "5.4.11", "dev": true}}}`,
		"/app/package.json":         `{"devDependencies": {"vite": "^5"}}`,
		"/app/pnpm-lock.yaml":       "lockfileVersion: '9.0'\n",
		"/app/bun.lockb":            "\x00",
		"/app/broken/composer.lock": `{"packages": [`,
	})
	res := Scan(fsys, "/app")
	check(t, res, []string{"laravel/framework@12.0.1 +direct", "vite@5.4.11 +direct +dev"},
		[]string{"bun.lockb found but not parsed (binary format; run `bun install --save-text-lockfile` once to write bun.lock); its packages are missing from the inventory"})
	if len(res.Files) != 3 { // an empty pnpm lock still counts
		t.Errorf("files = %v", res.Files)
	}
	if p, ok := Find(res.Packages, Composer, "laravel/framework"); !ok || p.Version != "12.0.1" {
		t.Errorf("Find = %+v, %v", p, ok)
	}

	broken := Scan(fsys, "/app/broken")
	if len(broken.Packages) != 0 || len(broken.Warnings) != 1 || !strings.HasPrefix(broken.Warnings[0], "composer.lock: invalid JSON") {
		t.Errorf("broken = %+v", broken)
	}
	if broken.Hash == "" {
		t.Error("broken lock file must still be hashed (it was deployed)")
	}

	empty := Scan(fsys, "/nothing")
	if empty.Hash != "" || len(empty.Files) != 0 || empty.Packages == nil || empty.Warnings == nil {
		t.Errorf("empty = %+v (want no hash, non-nil empty slices)", empty)
	}
}

func TestHashChangesWithContent(t *testing.T) {
	lock := `{"packages": [{"name": "a/b", "version": "1.0.0"}]}`
	h1 := Scan(mapFS(map[string]string{"/app/composer.lock": lock}), "/app").Hash
	h2 := Scan(mapFS(map[string]string{"/app/composer.lock": lock}), "/app").Hash
	h3 := Scan(mapFS(map[string]string{"/app/composer.lock": strings.Replace(lock, "1.0.0", "1.0.1", 1)}), "/app").Hash
	h4 := Scan(mapFS(map[string]string{"/app/composer.lock": lock, "/app/composer.json": `{"description": "x"}`}), "/app").Hash
	if h1 != h2 || h1 == h3 {
		t.Errorf("hash not stable/sensitive: %s %s %s", h1, h2, h3)
	}
	if h1 != h4 {
		t.Error("manifest changes must not change the lock hash")
	}
}

func TestHashMatchesScan(t *testing.T) {
	for _, host := range []string{"web-laravel", "web-django", "web-next", "web-mixed"} {
		root, err := os.OpenRoot(filepath.Join("..", "testdata", host))
		if err != nil {
			t.Fatal(err)
		}
		for _, dir := range []string{"/var/www/shop", "/var/www/crm/current", "/srv/portal", "/var/www/app-front", "/opt/landing", "/var/www/market-backend", "/nonexistent"} {
			if got, want := Hash(root.FS(), dir), Scan(root.FS(), dir).Hash; got != want {
				t.Errorf("%s %s: Hash %q != Scan %q", host, dir, got, want)
			}
		}
		root.Close()
	}
	if h := Hash(mapFS(map[string]string{"/app/composer.lock": "{"}), "/app"); h == "" {
		t.Error("a malformed lock file still counts: it was deployed")
	}
}

// TestGolden pins the result for every app directory in the fixtures.
// Regenerate: go test ./internal/agent/lockfile -run Golden -update
func TestGolden(t *testing.T) {
	var dirs []string
	for _, pattern := range []string{"composer.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "requirements.txt", "poetry.lock", "uv.lock"} {
		m, _ := filepath.Glob("../testdata/web-*/*/*/*/" + pattern)
		m2, _ := filepath.Glob("../testdata/web-*/*/*/*/*/*/" + pattern) // releases/N
		m3, _ := filepath.Glob("../testdata/web-*/*/*/" + pattern)
		for _, f := range slices.Concat(m, m2, m3) {
			if d := filepath.Dir(f); !slices.Contains(dirs, d) {
				dirs = append(dirs, d)
			}
		}
	}
	slices.Sort(dirs)
	if len(dirs) < 12 {
		t.Fatalf("found only %d fixture app dirs: %v", len(dirs), dirs)
	}

	golden := map[string]Result{}
	for _, d := range dirs {
		rel, _ := filepath.Rel("../testdata", d)
		host, appPath, _ := strings.Cut(filepath.ToSlash(rel), "/")
		root, err := os.OpenRoot(filepath.Join("../testdata", host))
		if err != nil {
			t.Fatal(err)
		}
		golden[host+":/"+appPath] = Scan(root.FS(), "/"+appPath)
		root.Close()
	}
	got, err := json.MarshalIndent(golden, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	const file = "testdata/fixtures.golden.json"
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("%v (run with -update to create)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs; run with -update and review the diff", file)
	}
}

// FuzzRequirements: the hand-rolled line parser must never panic.
func FuzzRequirements(f *testing.F) {
	for _, s := range []string{"django==5.2.7\n    # via\n    #   -r a.in\n", "a[b]==1 \\\n --hash=x", "-e x", "# via", "x==", "==1"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		pkgs, _, err := parseRequirements(nil, "", data)
		if err != nil {
			return
		}
		for _, p := range pkgs {
			if p.Name == "" || p.Version == "" {
				t.Fatalf("empty name/version: %+v from %q", p, data)
			}
		}
	})
}

func ExamplePURL() {
	fmt.Println(PURL(NPM, "@next/env", "15.5.4"))
	// Output: pkg:npm/%40next/env@15.5.4
}
