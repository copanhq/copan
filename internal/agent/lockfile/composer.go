// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package lockfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
)

type composerLock struct {
	Packages    []composerPkg `json:"packages"`
	PackagesDev []composerPkg `json:"packages-dev"` // null in some Composer 1 locks
}

type composerPkg struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type composerJSON struct {
	Require    map[string]string `json:"require"`
	RequireDev map[string]string `json:"require-dev"`
}

// parseComposer reads composer.lock; composer.json next to it says which
// packages are direct dependencies.
func parseComposer(fsys fs.FS, dir string, data []byte) ([]Package, []string, error) {
	var lock composerLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid JSON: %w", err)
	}

	var warns []string
	direct := map[string]bool{}
	manifest, err := readFile(fsys, path.Join(dir, "composer.json"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		warns = append(warns, "composer.json missing, direct dependencies unknown")
	case err != nil:
		warns = append(warns, fmt.Sprintf("composer.json: %v", err))
	default:
		var cj composerJSON
		if err := json.Unmarshal(manifest, &cj); err != nil {
			warns = append(warns, fmt.Sprintf("composer.json: invalid JSON: %v", err))
		}
		for name := range cj.Require {
			direct[strings.ToLower(name)] = true
		}
		for name := range cj.RequireDev {
			direct[strings.ToLower(name)] = true
		}
	}

	pkgs := make([]Package, 0, len(lock.Packages)+len(lock.PackagesDev))
	add := func(list []composerPkg, dev bool) {
		for _, p := range list {
			name := strings.ToLower(p.Name)
			if name == "" || p.Version == "" {
				continue
			}
			v := composerVersion(p.Version)
			pkgs = append(pkgs, Package{
				Ecosystem: Composer,
				Name:      name,
				Version:   v,
				PURL:      PURL(Composer, name, v),
				Direct:    direct[name],
				Dev:       dev,
			})
		}
	}
	add(lock.Packages, false)
	add(lock.PackagesDev, true)
	return pkgs, warns, nil
}

// composerVersion strips the tag prefix: "v11.31.0" → "11.31.0". Branch
// versions ("dev-main", "2.x-dev") are kept as is: they identify the install
// in the inventory even though OSV can't match them.
func composerVersion(v string) string {
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && '0' <= v[1] && v[1] <= '9' {
		return v[1:]
	}
	return v
}
