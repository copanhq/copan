// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package lockfile

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
)

type npmLock struct {
	LockfileVersion int                 `json:"lockfileVersion"`
	Packages        map[string]npmEntry `json:"packages"`     // v2, v3
	Dependencies    map[string]npmV1Dep `json:"dependencies"` // v1 (and v2, ignored there)
}

type npmEntry struct {
	Name                 string            `json:"name"` // set for aliases: key node_modules/string-width-cjs, name string-width
	Version              string            `json:"version"`
	Dev                  bool              `json:"dev"`
	DevOptional          bool              `json:"devOptional"`
	Link                 bool              `json:"link"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

type npmV1Dep struct {
	Version      string              `json:"version"`
	Dev          bool                `json:"dev"`
	Dependencies map[string]npmV1Dep `json:"dependencies"`
}

// parseNPM reads package-lock.json. Direct dependencies come from package.json,
// or from the lock's root entry ("") when package.json is missing.
func parseNPM(fsys fs.FS, dir string, data []byte) ([]Package, []string, error) {
	var lock npmLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid JSON: %w", err)
	}

	var warns []string
	direct, err := npmDirect(fsys, dir)
	if err != nil {
		if root, ok := lock.Packages[""]; ok {
			direct = root.directSet()
		} else {
			warns = append(warns, fmt.Sprintf("package.json: %v; direct dependencies unknown", err))
		}
	}

	var pkgs []Package
	switch {
	case lock.LockfileVersion >= 2 && lock.Packages != nil:
		for key, e := range lock.Packages {
			// "" is the project itself; keys without node_modules/ are workspace
			// sources; link entries point at them. None of them are registry packages.
			i := strings.LastIndex(key, "node_modules/")
			if i < 0 || e.Link || e.Version == "" {
				continue
			}
			name := cmp.Or(e.Name, key[i+len("node_modules/"):])
			topLevel := i == 0 && !strings.Contains(key[len("node_modules/"):], "node_modules/")
			pkgs = appendNPM(pkgs, name, e.Version, topLevel && direct[key[len("node_modules/"):]], e.Dev || e.DevOptional)
		}
	case lock.LockfileVersion == 1 || lock.Dependencies != nil:
		var walk func(deps map[string]npmV1Dep, top bool)
		walk = func(deps map[string]npmV1Dep, top bool) {
			for key, d := range deps {
				name, version := key, d.Version
				if alias, ok := strings.CutPrefix(version, "npm:"); ok { // "npm:string-width@4.2.3"
					if at := strings.LastIndex(alias, "@"); at > 0 {
						name, version = alias[:at], alias[at+1:]
					}
				}
				pkgs = appendNPM(pkgs, name, version, top && direct[key], d.Dev)
				walk(d.Dependencies, false)
			}
		}
		walk(lock.Dependencies, true)
	default:
		return nil, warns, fmt.Errorf("unsupported lockfileVersion %d", lock.LockfileVersion)
	}
	return pkgs, warns, nil
}

// appendNPM skips non-registry versions: file:, link:, git URLs, tarball URLs.
func appendNPM(pkgs []Package, name, version string, direct, dev bool) []Package {
	if name == "" || version == "" || strings.Contains(version, ":") || strings.Contains(version, "/") {
		return pkgs
	}
	return append(pkgs, Package{
		Ecosystem: NPM,
		Name:      name,
		Version:   version,
		PURL:      PURL(NPM, name, version),
		Direct:    direct,
		Dev:       dev,
	})
}

func npmDirect(fsys fs.FS, dir string) (map[string]bool, error) {
	pj, err := readPackageJSON(fsys, dir)
	if err != nil {
		return nil, err
	}
	return pj.directSet(), nil
}

// readPackageJSON reads the manifest next to a lock file.
func readPackageJSON(fsys fs.FS, dir string) (npmEntry, error) {
	var pj npmEntry
	data, err := readFile(fsys, path.Join(dir, "package.json"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return pj, errors.New("missing")
		}
		return pj, err
	}
	if err := json.Unmarshal(data, &pj); err != nil {
		return npmEntry{}, fmt.Errorf("invalid JSON: %w", err)
	}
	return pj, nil
}

func (e npmEntry) directSet() map[string]bool {
	set := map[string]bool{}
	for _, m := range []map[string]string{e.Dependencies, e.DevDependencies, e.OptionalDependencies, e.PeerDependencies} {
		for name := range m {
			set[name] = true
		}
	}
	return set
}
