// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package lockfile

import (
	"fmt"
	"io/fs"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// pnpm-lock.yaml comes in three key styles:
//
//	v5 (pnpm 6-7, lockfileVersion 5.x): packages "/@scope/name/1.0.0_peer@1", dev flags
//	v6 (pnpm 8, '6.0'):                 packages "/@scope/name@1.0.0(peer@1)", dev flags
//	v9 (pnpm 9+, '9.0'):                packages "@scope/name@1.0.0", snapshots with peers, no dev flags
type pnpmLock struct {
	LockfileVersion string                  `yaml:"lockfileVersion"`
	Importers       map[string]pnpmImporter `yaml:"importers"` // workspaces; always present in v9
	Top             pnpmImporter            `yaml:",inline"`   // single-project v5/v6: deps at the top level
	Packages        map[string]pnpmPackage  `yaml:"packages"`
	Snapshots       map[string]pnpmPackage  `yaml:"snapshots"` // v9: the installed variants, with dependencies
}

type pnpmImporter struct {
	Dependencies         pnpmDeps `yaml:"dependencies"`
	DevDependencies      pnpmDeps `yaml:"devDependencies"`
	OptionalDependencies pnpmDeps `yaml:"optionalDependencies"`
}

type pnpmPackage struct {
	Dev                  *bool             `yaml:"dev"` // v5/v6 only: true dev-only, false prod-only, absent both
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"` // real optional deps, and resolved optional peers
	PeerDependenciesMeta map[string]struct {
		Optional bool `yaml:"optional"`
	} `yaml:"peerDependenciesMeta"`
}

// pnpmDeps maps a dependency name to its resolved reference. v5 writes the
// reference directly ("1.0.0"); v6 and v9 write {specifier, version}.
type pnpmDeps map[string]string

func (d *pnpmDeps) UnmarshalYAML(n *yaml.Node) error {
	var raw map[string]yaml.Node
	if err := n.Decode(&raw); err != nil {
		return err
	}
	*d = make(pnpmDeps, len(raw))
	for name, v := range raw {
		if v.Kind == yaml.ScalarNode {
			(*d)[name] = v.Value
			continue
		}
		var ref struct {
			Version string `yaml:"version"`
		}
		if err := v.Decode(&ref); err != nil {
			return err
		}
		(*d)[name] = ref.Version
	}
	return nil
}

func parsePNPM(_ fs.FS, _ string, data []byte) ([]Package, []string, error) {
	var lock pnpmLock
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid YAML: %w", err)
	}
	major, _ := strconv.Atoi(strings.SplitN(lock.LockfileVersion, ".", 2)[0])
	style := 9
	switch {
	case lock.Snapshots != nil || major >= 9:
	case major == 6:
		style = 6
	case major == 5:
		style = 5
	default:
		return nil, nil, fmt.Errorf("unsupported lockfileVersion %q", lock.LockfileVersion)
	}

	nodes := lock.Packages
	if style == 9 {
		nodes = lock.Snapshots
		if nodes == nil { // a v9 lock without snapshots has nothing installed
			nodes = lock.Packages
		}
	}

	g := newDepGraph()
	for id, p := range nodes {
		meta := p.PeerDependenciesMeta
		if style == 9 { // peer metadata sits on the package, not the snapshot
			base, _, _ := strings.Cut(id, "(")
			meta = lock.Packages[base].PeerDependenciesMeta
		}
		for _, deps := range []map[string]string{p.Dependencies, p.OptionalDependencies} {
			for name, ref := range deps {
				if meta[name].Optional {
					continue // an optional peer that happens to be installed: not needed, as npm sees it
				}
				g.edge(id, pnpmTarget(name, ref, style))
			}
		}
	}
	importers := lock.Importers
	if importers == nil {
		importers = map[string]pnpmImporter{".": lock.Top}
	}
	var prod, dev []string
	for _, imp := range importers {
		for _, deps := range []pnpmDeps{imp.Dependencies, imp.OptionalDependencies} {
			for name, ref := range deps {
				prod = append(prod, pnpmTarget(name, ref, style))
			}
		}
		for name, ref := range imp.DevDependencies {
			dev = append(dev, pnpmTarget(name, ref, style))
		}
	}
	classify := g.classify(prod, dev)

	var pkgs []Package
	for id, p := range nodes {
		name, version, ok := pnpmNameVersion(id, style)
		if !ok {
			continue // file:, link:, git and tarball dependencies
		}
		direct, devOnly := classify(id)
		if p.Dev != nil {
			devOnly = *p.Dev
		}
		pkgs = appendNPM(pkgs, name, version, direct, devOnly)
	}
	return pkgs, nil, nil
}

// pnpmNameVersion splits a package key. v6 and v9 keys are
// "@scope/name@1.0.0(peer@1)" (v6 with a leading "/"); v5 keys are
// "/@scope/name/1.0.0_peer@1". v5/v6 keys without the leading "/" are not
// from a registry.
func pnpmNameVersion(key string, style int) (name, version string, ok bool) {
	k := key
	if style != 9 {
		if k, ok = strings.CutPrefix(key, "/"); !ok {
			return "", "", false
		}
	}
	if style == 5 {
		i := strings.LastIndexByte(k, '/')
		if i <= 0 {
			return "", "", false
		}
		name, version = k[:i], k[i+1:]
		version, _, _ = strings.Cut(version, "_")
		return name, version, true
	}
	k, _, _ = strings.Cut(k, "(")
	i := strings.LastIndexByte(k, '@')
	if i <= 0 {
		return "", "", false
	}
	return k[:i], k[i+1:], true
}

// pnpmTarget turns a dependency (name, reference) into the key of the package
// it resolves to. An alias reference names the real package: v9
// "string-width@4.2.3", v5/v6 "/string-width@4.2.3" or "/string-width/4.2.3".
func pnpmTarget(name, ref string, style int) string {
	switch style {
	case 9:
		if base, _, _ := strings.Cut(ref, "("); strings.Contains(base, "@") {
			return ref
		}
		return name + "@" + ref
	case 6:
		if strings.HasPrefix(ref, "/") {
			return ref
		}
		return "/" + name + "@" + ref
	default:
		if strings.HasPrefix(ref, "/") {
			return ref
		}
		return "/" + name + "/" + ref
	}
}
