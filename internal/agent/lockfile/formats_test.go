// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package lockfile

import (
	"strings"
	"testing"
)

func TestPNPMv6(t *testing.T) {
	res := Scan(mapFS(map[string]string{
		"/app/pnpm-lock.yaml": `lockfileVersion: '6.0'
dependencies:
  react-dom:
    specifier: 18.2.0
    version: 18.2.0(react@18.2.0)
  lp:
    specifier: npm:left-pad@1.3.0
    version: /left-pad@1.3.0
  local:
    specifier: file:../local
    version: file:../local
devDependencies:
  '@types/node':
    specifier: ^20
    version: 20.0.0
packages:
  /react-dom@18.2.0(react@18.2.0):
    dependencies:
      react: 18.2.0
      scheduler: 0.23.0
    dev: false
  /react@18.2.0:
    dev: false
  /scheduler@0.23.0:
    dev: false
  /left-pad@1.3.0:
    dev: false
  /@types/node@20.0.0:
    dev: true
  file:../local:
    name: local
    version: 1.0.0
    dev: false
`}), "/app")
	check(t, res, []string{
		"@types/node@20.0.0 +direct +dev",
		"left-pad@1.3.0 +direct",
		"react@18.2.0",
		"react-dom@18.2.0 +direct",
		"scheduler@0.23.0",
	}, []string{})
}

func TestPNPMv5(t *testing.T) {
	res := Scan(mapFS(map[string]string{
		"/app/pnpm-lock.yaml": `lockfileVersion: 5.4
specifiers:
  '@emotion/react': ^11
  vitest: ^0.34
dependencies:
  '@emotion/react': 11.11.1_react@18.2.0
devDependencies:
  vitest: 0.34.6
packages:
  /@emotion/react/11.11.1_react@18.2.0:
    dependencies:
      react: 18.2.0
    dev: false
  /react/18.2.0:
    dev: false
  /vitest/0.34.6:
    dependencies:
      tinypool: 0.7.0
    dev: true
  /tinypool/0.7.0:
    dev: true
  github.com/user/repo/abc123:
    name: repo
    version: 1.0.0
    dev: false
`}), "/app")
	check(t, res, []string{
		"@emotion/react@11.11.1 +direct",
		"react@18.2.0",
		"tinypool@0.7.0 +dev",
		"vitest@0.34.6 +direct +dev",
	}, []string{})
}

func TestPNPMv9Workspace(t *testing.T) {
	// No dev flags in v9: dev comes from the graph. A package that both a
	// prod and a dev dependency need is prod.
	res := Scan(mapFS(map[string]string{
		"/app/pnpm-lock.yaml": `lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      vite:
        specifier: ^5
        version: 5.4.11
  apps/web:
    dependencies:
      next:
        specifier: 15.5.4
        version: 15.5.4(react@19.2.0)
      ui:
        specifier: workspace:*
        version: link:../../packages/ui
packages:
  next@15.5.4:
    peerDependencies:
      react: ^19
  react@19.2.0: {}
  postcss@8.4.31: {}
  vite@5.4.11: {}
  esbuild@0.21.5: {}
  nanoid@3.3.11: {}
snapshots:
  next@15.5.4(react@19.2.0):
    dependencies:
      postcss: 8.4.31
      react: 19.2.0
  react@19.2.0: {}
  postcss@8.4.31:
    dependencies:
      nanoid: 3.3.11
  vite@5.4.11:
    dependencies:
      esbuild: 0.21.5
      postcss: 8.4.31
  esbuild@0.21.5: {}
  nanoid@3.3.11: {}
`}), "/app")
	check(t, res, []string{
		"esbuild@0.21.5 +dev",
		"nanoid@3.3.11",
		"next@15.5.4 +direct",
		"postcss@8.4.31",
		"react@19.2.0",
		"vite@5.4.11 +direct +dev",
	}, []string{})
}

func TestYarnClassicNonRegistry(t *testing.T) {
	res := Scan(mapFS(map[string]string{
		"/app/package.json": `{"dependencies": {"left-pad": "^1.3.0", "mylib": "git+https://example.com/mylib.git", "local": "file:../local", "gh": "user/gh"}}`,
		"/app/yarn.lock": `# yarn lockfile v1


"@scope/util@^2.0.0":
  version "2.1.0"
  resolved "https://registry.yarnpkg.com/@scope/util/-/util-2.1.0.tgz"

left-pad@^1.3.0:
  version "1.3.0"
  resolved "https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz"
  dependencies:
    "@scope/util" "^2.0.0"

"mylib@git+https://example.com/mylib.git":
  version "0.1.0"
  resolved "git+https://example.com/mylib.git#abc"

"local@file:../local":
  version "1.0.0"

gh@user/gh:
  version "3.0.0"
  resolved "https://codeload.github.com/user/gh/tar.gz/abc"
`}), "/app")
	check(t, res, []string{"@scope/util@2.1.0", "left-pad@1.3.0 +direct"}, []string{})
}

func TestYarnWithoutPackageJSON(t *testing.T) {
	res := Scan(mapFS(map[string]string{
		"/app/yarn.lock": "# yarn lockfile v1\n\nms@^2.1.3:\n  version \"2.1.3\"\n",
	}), "/app")
	check(t, res, []string{"ms@2.1.3"}, []string{"yarn.lock: package.json: missing; direct and dev dependencies unknown"})
}

func TestBunWorkspacesAndSources(t *testing.T) {
	res := Scan(mapFS(map[string]string{
		"/app/bun.lock": `{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "app",
      "dependencies": {"next": "15.5.4", "ui": "workspace:*", "local": "file:../local", "gh": "github:user/gh",},
      "devDependencies": {"@types/node": "^20",},
    },
    "packages/ui": {
      "name": "ui",
      "dependencies": {"clsx": "2.1.1",},
    },
  },
  "packages": {
    "next": ["next@15.5.4", "", {"dependencies": {"postcss": "8.4.31", "@swc/helpers": "0.5.15",},}, "sha512-a,}"],
    "next/postcss": ["postcss@8.4.31", "", {}, "sha512-b"],
    "postcss": ["postcss@8.5.6", "", {}, "sha512-c"],
    "@swc/helpers": ["@swc/helpers@0.5.15", "", {}, "sha512-d"],
    "@types/node": ["@types/node@20.0.0", "", {}, "sha512-e"],
    "ui": ["ui@workspace:packages/ui"],
    "clsx": ["clsx@2.1.1", "", {}, "sha512-f"],
    "local": ["local@file:../local", {}],
    "gh": ["gh@github:user/gh#abc", {}, "abc"],
  },
}`}), "/app")
	check(t, res, []string{
		"@swc/helpers@0.5.15",
		"@types/node@20.0.0 +direct +dev",
		"clsx@2.1.1 +direct",
		"next@15.5.4 +direct",
		"postcss@8.4.31",
		"postcss@8.5.6", // hoisted but needed by nobody: counted as prod
	}, []string{})
}

func TestPoetryOlderLocks(t *testing.T) {
	pyproject := `[tool.poetry.dependencies]
python = "^3.11"
Django = "^4.2"

[tool.poetry.group.dev.dependencies]
pytest = "^8"
`
	// Poetry 1.0-1.4: category.
	res := Scan(mapFS(map[string]string{
		"/app/pyproject.toml": pyproject,
		"/app/poetry.lock": `[[package]]
name = "Django"
version = "4.2.16"
category = "main"

[package.dependencies]
asgiref = ">=3.6.0,<4"

[[package]]
name = "asgiref"
version = "3.8.1"
category = "main"

[[package]]
name = "pytest"
version = "8.3.3"
category = "dev"

[[package]]
name = "internal-lib"
version = "0.1.0"
category = "main"

[package.source]
type = "git"
url = "https://example.com/internal-lib.git"
`}), "/app")
	check(t, res, []string{"asgiref@3.8.1", "django@4.2.16 +direct", "pytest@8.3.3 +direct +dev"}, []string{})

	// Poetry 1.5-1.8: neither category nor groups, so the graph decides.
	res = Scan(mapFS(map[string]string{
		"/app/pyproject.toml": pyproject,
		"/app/poetry.lock": `[[package]]
name = "django"
version = "4.2.16"
[package.dependencies]
asgiref = ">=3.6.0,<4"

[[package]]
name = "asgiref"
version = "3.8.1"

[[package]]
name = "pytest"
version = "8.3.3"
[package.dependencies]
iniconfig = "*"

[[package]]
name = "iniconfig"
version = "2.0.0"

[metadata]
lock-version = "2.0"
`}), "/app")
	check(t, res, []string{"asgiref@3.8.1", "django@4.2.16 +direct", "iniconfig@2.0.0 +dev", "pytest@8.3.3 +direct +dev"}, []string{})
}

func TestUVSources(t *testing.T) {
	res := Scan(mapFS(map[string]string{
		"/app/uv.lock": `version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "internal-lib" }, { name = "requests" }]

[package.optional-dependencies]
s3 = [{ name = "boto3" }]

[package.dev-dependencies]
dev = [{ name = "ruff" }]

[[package]]
name = "internal-lib"
version = "0.1.0"
source = { git = "https://example.com/internal-lib.git#abc" }

[[package]]
name = "requests"
version = "2.32.5"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "boto3"
version = "1.40.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "ruff"
version = "0.14.0"
source = { registry = "https://pypi.org/simple" }
`}), "/app")
	check(t, res, []string{"boto3@1.40.0 +direct", "requests@2.32.5 +direct", "ruff@0.14.0 +direct +dev"}, []string{})
}

func TestUnsupportedHints(t *testing.T) {
	res := Scan(mapFS(map[string]string{"/a/bun.lockb": "\x00"}), "/a")
	check(t, res, []string{}, []string{
		"bun.lockb found but not parsed (binary format; run `bun install --save-text-lockfile` once to write bun.lock); its packages are missing from the inventory",
	})
	both := Scan(mapFS(map[string]string{"/a/bun.lockb": "\x00", "/a/bun.lock": `{"lockfileVersion": 1, "packages": {}}`}), "/a")
	check(t, both, []string{}, []string{})
}

func TestStripTrailingCommas(t *testing.T) {
	for in, want := range map[string]string{
		`{"a": [1, 2,], "b": {"c": 1,},}`: `{"a": [1, 2], "b": {"c": 1}}`,
		`{"s": "x,}", "t": "\",]",}`:      `{"s": "x,}", "t": "\",]"}`,
		"[1,\n  ]":                        "[1\n  ]",
	} {
		if got := string(stripTrailingCommas([]byte(in))); got != want {
			t.Errorf("%s → %s, want %s", in, got, want)
		}
	}
}

func TestPipfileLock(t *testing.T) {
	lock := `{
    "_meta": {"hash": {"sha256": "ab12"}, "pipfile-spec": 6, "requires": {"python_version": "3.12"},
              "sources": [{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true}]},
    "default": {
        "django": {"hashes": ["sha256:aa"], "index": "pypi", "markers": "python_version >= '3.8'", "version": "==4.2.16"},
        "asgiref": {"hashes": ["sha256:bb"], "version": "==3.8.1"},
        "Typing_Extensions": {"version": "==4.12.2"},
        "internal-lib": {"git": "https://git.example.com/lib.git", "ref": "0a1b2c"},
        "myapp": {"editable": true, "path": "."},
        "legacy-pin": {"version": "===1.0-custom"}
    },
    "develop": {
        "pytest": {"version": "==8.3.3"},
        "pluggy": {"version": "==1.5.0"},
        "asgiref": {"version": "==3.8.1"}
    }
}`
	pipfile := `[[source]]
url = "https://pypi.org/simple"
name = "pypi"

[packages]
Django = "~=4.2"
internal-lib = {git = "https://git.example.com/lib.git", ref = "main"}
legacy_pin = "*"

[dev-packages]
pytest = "*"
`
	res := Scan(mapFS(map[string]string{"/app/Pipfile.lock": lock, "/app/Pipfile": pipfile}), "/app")
	check(t, res, []string{
		"asgiref@3.8.1", // in both sections: production
		"django@4.2.16 +direct",
		"legacy-pin@1.0-custom +direct",
		"pluggy@1.5.0 +dev",
		"pytest@8.3.3 +direct +dev",
		"typing-extensions@4.12.2",
	}, []string{})
	if len(res.Files) != 1 || res.Hash == "" {
		t.Errorf("files %v, hash %q: Pipfile.lock must count as a lock file for deploys", res.Files, res.Hash)
	}

	// Without the Pipfile nothing can be called direct, and the warning says what that costs.
	res = Scan(mapFS(map[string]string{"/app/Pipfile.lock": lock}), "/app")
	if len(res.Packages) != 6 || res.Packages[1].Direct {
		t.Errorf("without Pipfile: %q", short(res.Packages))
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "Pipfile.lock: no Pipfile next to it") {
		t.Errorf("warnings = %q", res.Warnings)
	}
	res = Scan(mapFS(map[string]string{"/app/Pipfile.lock": "{not json"}), "/app")
	if len(res.Packages) != 0 || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "invalid JSON") {
		t.Errorf("broken lock: %q %q", short(res.Packages), res.Warnings)
	}
}
