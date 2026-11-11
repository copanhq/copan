// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package lockfile

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"net/url"
	"strings"

	"go.yaml.in/yaml/v3"
)

// parseYarn reads yarn.lock: the classic v1 format (Yarn 1) or the YAML
// format of Yarn 2+ ("berry", with a __metadata entry). Neither records
// dev-only packages; they come from walking the graph from package.json.
func parseYarn(fsys fs.FS, dir string, data []byte) ([]Package, []string, error) {
	pj, pjErr := readPackageJSON(fsys, dir)
	var warns []string
	if pjErr != nil {
		warns = append(warns, fmt.Sprintf("package.json: %v; direct and dev dependencies unknown", pjErr))
	}
	if bytes.HasPrefix(data, []byte("__metadata:")) || bytes.Contains(data, []byte("\n__metadata:")) {
		pkgs, err := parseYarnBerry(pj, data)
		return pkgs, warns, err
	}
	return parseYarnClassic(pj, data), warns, nil
}

// ---- Yarn 1 ----

type yarnEntry struct {
	descriptors []string // "debug@^2.6.9", "lp@npm:left-pad@1.3.0"
	version     string
	deps        []string // descriptors
}

// parseYarnClassic reads the v1 format:
//
//	"@babel/code-frame@^7.0.0", "@babel/code-frame@^7.10.4":
//	  version "7.12.13"
//	  resolved "https://registry.yarnpkg.com/…"
//	  dependencies:
//	    "@babel/highlight" "^7.12.13"
func parseYarnClassic(pj npmEntry, data []byte) []Package {
	index := map[string]*yarnEntry{}
	var entries []*yarnEntry
	var cur *yarnEntry
	inDeps := false

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		switch indent := len(line) - len(strings.TrimLeft(line, " ")); {
		case indent == 0:
			cur = &yarnEntry{}
			for _, d := range strings.Split(strings.TrimSuffix(t, ":"), ",") {
				d = unquote(strings.TrimSpace(d))
				cur.descriptors = append(cur.descriptors, d)
				index[d] = cur
			}
			entries = append(entries, cur)
			inDeps = false
		case cur == nil:
		case indent == 2:
			inDeps = t == "dependencies:" || t == "optionalDependencies:"
			if k, v, ok := yarnField(t); ok && k == "version" {
				cur.version = v
			}
		case inDeps:
			if k, v, ok := yarnField(t); ok {
				cur.deps = append(cur.deps, k+"@"+v)
			}
		}
	}

	id := func(e *yarnEntry) string { return e.descriptors[0] }
	g := newDepGraph()
	for _, e := range entries {
		for _, d := range e.deps {
			if t, ok := index[d]; ok {
				g.edge(id(e), id(t))
			}
		}
	}
	root := func(deps map[string]string) (out []string) {
		for name, rng := range deps {
			if t, ok := index[name+"@"+rng]; ok {
				out = append(out, id(t))
			}
		}
		return out
	}
	classify := g.classify(
		append(root(pj.Dependencies), root(pj.OptionalDependencies)...),
		root(pj.DevDependencies))

	var pkgs []Package
	for _, e := range entries {
		name, rng := splitDescriptor(e.descriptors[0])
		name, ok := yarnRegistryName(name, rng)
		if !ok {
			continue
		}
		direct, dev := classify(id(e))
		pkgs = appendNPM(pkgs, name, e.version, direct, dev)
	}
	return pkgs
}

// yarnField splits `version "1.2.3"` or `"@babel/highlight" "^7.12.13"`.
func yarnField(t string) (key, value string, ok bool) {
	if strings.HasPrefix(t, `"`) {
		end := strings.IndexByte(t[1:], '"')
		if end < 0 {
			return "", "", false
		}
		key, t = t[1:end+1], t[end+2:]
	} else {
		i := strings.IndexByte(t, ' ')
		if i < 0 {
			return "", "", false
		}
		key, t = t[:i], t[i:]
	}
	return key, unquote(strings.TrimSpace(t)), true
}

// splitDescriptor splits "name@range" at the "@" after the name; the range
// can contain "@" itself ("lp@npm:left-pad@1.3.0").
func splitDescriptor(d string) (name, rng string) {
	if len(d) < 2 {
		return d, ""
	}
	i := strings.IndexByte(d[1:], '@') + 1
	if i == 0 {
		return d, ""
	}
	return d[:i], d[i+1:]
}

// yarnRegistryName resolves an "npm:" alias to the real package name and
// rejects ranges that aren't from a registry: file:, link:, git, URLs and
// GitHub "user/repo" shorthands.
func yarnRegistryName(name, rng string) (string, bool) {
	if rest, ok := strings.CutPrefix(rng, "npm:"); ok {
		if n, r := splitDescriptor(rest); r != "" {
			name, rng = n, r // alias: "npm:left-pad@1.3.0"
		} else {
			rng = rest // "npm:^1.2.0"
		}
	}
	if strings.ContainsAny(rng, ":/") {
		return "", false
	}
	return name, true
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// ---- Yarn 2+ ----

type berryEntry struct {
	Version              string            `yaml:"version"`
	Resolution           string            `yaml:"resolution"` // "debug@npm:2.6.9"
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

func parseYarnBerry(pj npmEntry, data []byte) ([]Package, error) {
	var raw map[string]berryEntry
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	index := map[string]string{} // descriptor → resolution
	for key, e := range raw {
		if key == "__metadata" || e.Resolution == "" {
			continue
		}
		for _, d := range strings.Split(key, ",") {
			index[strings.TrimSpace(d)] = e.Resolution
		}
	}
	resolve := func(name, rng string) string {
		if !strings.Contains(rng, ":") {
			rng = "npm:" + rng // package.json ranges without a protocol
		}
		return index[name+"@"+rng]
	}

	g := newDepGraph()
	var prod, dev []string
	for _, e := range raw {
		for _, deps := range []map[string]string{e.Dependencies, e.OptionalDependencies} {
			for name, rng := range deps {
				g.edge(e.Resolution, resolve(name, rng))
			}
		}
		// A patched package ("resolve@patch:resolve@npm%3A1.22.8#…") wraps the
		// npm one: whoever needs the patch needs the original.
		if inner, ok := strings.CutPrefix(berryProtocol(e.Resolution), "patch:"); ok {
			inner, _, _ = strings.Cut(inner, "#")
			if d, err := url.PathUnescape(inner); err == nil {
				g.edge(e.Resolution, index[d])
			}
		}
		if strings.HasPrefix(berryProtocol(e.Resolution), "workspace:") {
			for name, rng := range e.Dependencies {
				_, inDev := pj.DevDependencies[name]
				_, inProd := pj.Dependencies[name]
				_, inOpt := pj.OptionalDependencies[name]
				if inDev && !inProd && !inOpt {
					dev = append(dev, resolve(name, rng))
				} else {
					prod = append(prod, resolve(name, rng))
				}
			}
		}
	}
	classify := g.classify(prod, dev)

	var pkgs []Package
	for _, e := range raw {
		version, ok := strings.CutPrefix(berryProtocol(e.Resolution), "npm:")
		if !ok {
			continue // workspace:, patch:, file:, link:, portal:, git and URL resolutions
		}
		name := strings.TrimSuffix(e.Resolution, "@npm:"+version)
		direct, devOnly := classify(e.Resolution)
		pkgs = appendNPM(pkgs, name, version, direct, devOnly)
	}
	return pkgs, nil
}

// berryProtocol returns the part of a resolution after the package name:
// "@types/node@npm:20.0.0" → "npm:20.0.0".
func berryProtocol(resolution string) string {
	_, rest := splitDescriptor(resolution)
	return rest
}
