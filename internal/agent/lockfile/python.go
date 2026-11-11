// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package lockfile

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"

	"github.com/BurntSushi/toml"
)

// ---- poetry.lock ----

type poetryLock struct {
	Package []struct {
		Name         string         `toml:"name"`
		Version      string         `toml:"version"`
		Category     string         `toml:"category"` // lock-version 1.x: "main" or "dev"
		Groups       []string       `toml:"groups"`   // lock-version 2.1 (Poetry 2): ["main", "dev"]
		Dependencies map[string]any `toml:"dependencies"`
		Source       *struct {
			Type string `toml:"type"` // git, url, file, directory; "legacy" is a private index
		} `toml:"source"`
	} `toml:"package"`
}

// parsePoetry reads poetry.lock. Dev-only packages come from groups (Poetry 2)
// or category (Poetry 1.0-1.4); locks from Poetry 1.5-1.8 have neither, so
// the graph from pyproject.toml's groups decides.
func parsePoetry(fsys fs.FS, dir string, data []byte) ([]Package, []string, error) {
	var lock poetryLock
	if err := toml.Unmarshal(data, &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid TOML: %w", err)
	}
	prod, dev, warns := readPyproject(fsys, dir)

	g := newDepGraph()
	for _, p := range lock.Package {
		for dep := range p.Dependencies {
			g.edge(pypiName(p.Name), pypiName(dep))
		}
	}
	classify := g.classify(prod, dev)

	pkgs := make([]Package, 0, len(lock.Package))
	for _, p := range lock.Package {
		if p.Source != nil && p.Source.Type != "legacy" || p.Name == "" || p.Version == "" {
			continue
		}
		name := pypiName(p.Name)
		direct, devOnly := classify(name)
		switch {
		case len(p.Groups) > 0:
			devOnly = !slices.Contains(p.Groups, "main")
		case p.Category != "":
			devOnly = p.Category == "dev"
		}
		pkgs = append(pkgs, Package{Ecosystem: PyPI, Name: name, Version: p.Version, PURL: PURL(PyPI, name, p.Version), Direct: direct, Dev: devOnly})
	}
	return pkgs, warns, nil
}

// ---- uv.lock ----

type uvLock struct {
	Version int         `toml:"version"`
	Package []uvPackage `toml:"package"`
}

type uvPackage struct {
	Name                 string             `toml:"name"`
	Version              string             `toml:"version"`
	Source               map[string]any     `toml:"source"` // {registry = …} | {virtual = "."} | {editable = "."} | {git = …} | {path = …} | {url = …}
	Dependencies         []uvDep            `toml:"dependencies"`
	OptionalDependencies map[string][]uvDep `toml:"optional-dependencies"` // extras
	DevDependencies      map[string][]uvDep `toml:"dev-dependencies"`      // dependency groups
}

type uvDep struct {
	Name    string `toml:"name"`
	Version string `toml:"version"` // only when the lock has several versions of the name
}

// parseUV reads uv.lock. The project and its workspace members (source
// virtual or editable) are the roots: their dependencies are direct, their
// dev-dependencies groups are dev.
func parseUV(_ fs.FS, _ string, data []byte) ([]Package, []string, error) {
	var lock uvLock
	if err := toml.Unmarshal(data, &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid TOML: %w", err)
	}
	ids := map[string][]string{} // name → "name@version" of every locked version
	for _, p := range lock.Package {
		n := pypiName(p.Name)
		ids[n] = append(ids[n], n+"@"+p.Version)
	}
	targets := func(d uvDep) []string {
		n := pypiName(d.Name)
		if d.Version != "" {
			return []string{n + "@" + d.Version}
		}
		return ids[n]
	}

	g := newDepGraph()
	var prod, dev []string
	for _, p := range lock.Package {
		id := pypiName(p.Name) + "@" + p.Version
		_, virtual := p.Source["virtual"]
		_, editable := p.Source["editable"]
		member := virtual || editable
		add := func(deps []uvDep, roots *[]string) {
			for _, d := range deps {
				for _, t := range targets(d) {
					g.edge(id, t)
					if member {
						*roots = append(*roots, t)
					}
				}
			}
		}
		add(p.Dependencies, &prod)
		for _, deps := range p.OptionalDependencies {
			add(deps, &prod)
		}
		for _, deps := range p.DevDependencies {
			add(deps, &dev)
		}
	}
	classify := g.classify(prod, dev)

	pkgs := make([]Package, 0, len(lock.Package))
	for _, p := range lock.Package {
		if _, ok := p.Source["registry"]; !ok || p.Version == "" {
			continue // the project itself, workspace members, git, path and URL sources
		}
		name := pypiName(p.Name)
		direct, devOnly := classify(name + "@" + p.Version)
		pkgs = append(pkgs, Package{Ecosystem: PyPI, Name: name, Version: p.Version, PURL: PURL(PyPI, name, p.Version), Direct: direct, Dev: devOnly})
	}
	return pkgs, nil, nil
}

// ---- pyproject.toml ----

type pyproject struct {
	Project struct {
		Dependencies         []string            `toml:"dependencies"`
		OptionalDependencies map[string][]string `toml:"optional-dependencies"`
	} `toml:"project"`
	DependencyGroups map[string][]any `toml:"dependency-groups"` // PEP 735: strings or {include-group = "…"}
	Tool             struct {
		Poetry struct {
			Dependencies    map[string]any `toml:"dependencies"`
			DevDependencies map[string]any `toml:"dev-dependencies"` // Poetry < 1.2
			Group           map[string]struct {
				Dependencies map[string]any `toml:"dependencies"`
			} `toml:"group"`
		} `toml:"poetry"`
	} `toml:"tool"`
}

// pep508Name is the distribution name at the start of a requirement:
// "django[argon2]>=5.2; python_version>'3.10'" → "django".
var pep508Name = regexp.MustCompile(`^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)`)

// readPyproject returns the normalized names of the direct production and
// development dependencies declared in pyproject.toml.
func readPyproject(fsys fs.FS, dir string) (prod, dev []string, warns []string) {
	data, err := readFile(fsys, path.Join(dir, "pyproject.toml"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil, []string{"pyproject.toml missing, direct dependencies unknown"}
	case err != nil:
		return nil, nil, []string{fmt.Sprintf("pyproject.toml: %v", err)}
	}
	var pp pyproject
	if err := toml.Unmarshal(data, &pp); err != nil {
		return nil, nil, []string{fmt.Sprintf("pyproject.toml: invalid TOML: %v", err)}
	}
	req := func(list *[]string, s string) {
		if m := pep508Name.FindStringSubmatch(s); m != nil {
			*list = append(*list, pypiName(m[1]))
		}
	}
	keys := func(list *[]string, m map[string]any) {
		for name := range m {
			if name != "python" {
				*list = append(*list, pypiName(name))
			}
		}
	}
	for _, s := range pp.Project.Dependencies {
		req(&prod, s)
	}
	for _, extra := range pp.Project.OptionalDependencies {
		for _, s := range extra {
			req(&prod, s)
		}
	}
	for _, group := range pp.DependencyGroups {
		for _, item := range group {
			if s, ok := item.(string); ok { // {include-group = …} adds nothing new
				req(&dev, s)
			}
		}
	}
	keys(&prod, pp.Tool.Poetry.Dependencies)
	keys(&dev, pp.Tool.Poetry.DevDependencies)
	for name, g := range pp.Tool.Poetry.Group {
		if name == "main" {
			keys(&prod, g.Dependencies)
		} else {
			keys(&dev, g.Dependencies)
		}
	}
	return prod, dev, nil
}
