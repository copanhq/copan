// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package lockfile

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

// pipfileLock is Pipenv's Pipfile.lock: every pinned package, in "default"
// (production) or "develop" (dev).
type pipfileLock struct {
	Default map[string]pipfileEntry `json:"default"`
	Develop map[string]pipfileEntry `json:"develop"`
}

type pipfileEntry struct {
	// "==4.2.16". Absent for git, path and editable entries: not on PyPI.
	Version string `json:"version"`
}

// parsePipfileLock reads Pipfile.lock. Direct dependencies are the keys of
// the Pipfile next to it ([packages], [dev-packages]); the lock doesn't say.
// A package in both sections is a production one.
func parsePipfileLock(fsys fs.FS, dir string, data []byte) ([]Package, []string, error) {
	var lock pipfileLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid JSON: %w", err)
	}
	direct, warns := readPipfile(fsys, dir)

	type entry struct {
		version string
		dev     bool
	}
	pinned := map[string]entry{}
	add := func(section map[string]pipfileEntry, dev bool) {
		for name, e := range section {
			v, ok := strings.CutPrefix(e.Version, "==")
			if !ok || v == "" {
				continue // git, path, editable: no registry version
			}
			name = pypiName(name)
			if prev, seen := pinned[name]; seen && !prev.dev {
				continue // in default already: production wins
			}
			pinned[name] = entry{strings.TrimPrefix(v, "="), dev} // "===" is arbitrary equality
		}
	}
	add(lock.Default, false)
	add(lock.Develop, true)

	names := make([]string, 0, len(pinned))
	for n := range pinned {
		names = append(names, n)
	}
	sort.Strings(names)
	pkgs := make([]Package, 0, len(names))
	for _, n := range names {
		e := pinned[n]
		pkgs = append(pkgs, Package{Ecosystem: PyPI, Name: n, Version: e.version, PURL: PURL(PyPI, n, e.version), Direct: direct[n], Dev: e.dev})
	}
	return pkgs, warns, nil
}

// readPipfile returns the names the Pipfile asks for, normalized.
func readPipfile(fsys fs.FS, dir string) (direct map[string]bool, warns []string) {
	direct = map[string]bool{}
	data, err := readFile(fsys, path.Join(dir, "Pipfile"))
	if err != nil {
		if isNotExist(err) {
			return direct, []string{"no Pipfile next to it: direct dependencies unknown, so their vulnerabilities don't alert"}
		}
		return direct, []string{"Pipfile: " + err.Error()}
	}
	var pf struct {
		Packages    map[string]any `toml:"packages"`
		DevPackages map[string]any `toml:"dev-packages"`
	}
	if err := toml.Unmarshal(data, &pf); err != nil {
		return direct, []string{"Pipfile: invalid TOML: " + err.Error()}
	}
	for _, section := range []map[string]any{pf.Packages, pf.DevPackages} {
		for name := range section {
			direct[pypiName(name)] = true
		}
	}
	return direct, nil
}
