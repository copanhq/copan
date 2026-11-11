// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package lockfile

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
)

// bun.lock (Bun 1.2+, text): JSON with trailing commas.
//
//	"workspaces": {"": {"dependencies": {"next": "15.5.4"}, "devDependencies": {…}}},
//	"packages": {
//	  "next":         ["next@15.5.4", "", {"dependencies": {…}}, "sha512-…"],
//	  "next/postcss": ["postcss@8.4.31", "", {}, "sha512-…"],   ← nested copy
//	  "lp":           ["left-pad@1.3.0", "", {}, "sha512-…"],    ← alias
//	}
type bunLock struct {
	LockfileVersion int                          `json:"lockfileVersion"`
	Workspaces      map[string]npmEntry          `json:"workspaces"`
	Packages        map[string][]json.RawMessage `json:"packages"`
}

func parseBun(_ fs.FS, _ string, data []byte) ([]Package, []string, error) {
	var lock bunLock
	if err := json.Unmarshal(stripTrailingCommas(data), &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if lock.Packages == nil {
		return nil, nil, fmt.Errorf("no packages (lockfileVersion %d)", lock.LockfileVersion)
	}

	type entry struct {
		resolution string // "postcss@8.4.31"
		info       npmEntry
	}
	entries := make(map[string]entry, len(lock.Packages))
	for key, raw := range lock.Packages {
		var e entry
		if len(raw) == 0 || json.Unmarshal(raw[0], &e.resolution) != nil {
			continue
		}
		for _, r := range raw[1:] { // the info object's position depends on the source
			if len(r) > 0 && r[0] == '{' {
				json.Unmarshal(r, &e.info)
				break
			}
		}
		entries[key] = e
	}

	// resolve finds the package that dep of the package at key gets, the way
	// Node does: nested under key first, then under each parent, then top level.
	resolve := func(key, dep string) string {
		segs := bunSegments(key)
		for i := len(segs); i >= 0; i-- {
			cand := strings.Join(append(segs[:i:i], dep), "/")
			if _, ok := entries[cand]; ok {
				return cand
			}
		}
		return ""
	}

	g := newDepGraph()
	for key, e := range entries {
		for _, deps := range []map[string]string{e.info.Dependencies, e.info.OptionalDependencies, e.info.PeerDependencies} {
			for dep := range deps {
				g.edge(key, resolve(key, dep))
			}
		}
	}
	var prod, dev []string
	for path, ws := range lock.Workspaces {
		at := func(dep string) string {
			if path != "" && ws.Name != "" { // a workspace's own copies sit under its name
				if k := resolve(ws.Name, dep); k != "" {
					return k
				}
			}
			return resolve("", dep)
		}
		for _, deps := range []map[string]string{ws.Dependencies, ws.OptionalDependencies, ws.PeerDependencies} {
			for dep := range deps {
				prod = append(prod, at(dep))
			}
		}
		for dep := range ws.DevDependencies {
			dev = append(dev, at(dep))
		}
	}
	classify := g.classify(prod, dev)

	var pkgs []Package
	for key, e := range entries {
		i := strings.LastIndexByte(e.resolution, '@')
		if i <= 0 {
			continue
		}
		direct, devOnly := classify(key)
		pkgs = appendNPM(pkgs, e.resolution[:i], e.resolution[i+1:], direct, devOnly) // skips workspace:, file:, github: …
	}
	return pkgs, nil, nil
}

// bunSegments splits a packages key into package names: "next/@swc/helpers"
// → ["next", "@swc/helpers"].
func bunSegments(key string) []string {
	if key == "" {
		return nil
	}
	parts := strings.Split(key, "/")
	var segs []string
	for i := 0; i < len(parts); i++ {
		if strings.HasPrefix(parts[i], "@") && i+1 < len(parts) {
			segs = append(segs, parts[i]+"/"+parts[i+1])
			i++
			continue
		}
		segs = append(segs, parts[i])
	}
	return segs
}

// stripTrailingCommas turns JSON with trailing commas (as Bun writes it) into
// JSON: a comma followed only by whitespace and } or ] is dropped.
func stripTrailingCommas(b []byte) []byte {
	out := make([]byte, 0, len(b))
	inStr, esc := false, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			out = append(out, c)
			continue
		}
		if c == '"' {
			inStr = true
		} else if c == ',' {
			j := i + 1
			for j < len(b) && (b[j] == ' ' || b[j] == '\t' || b[j] == '\n' || b[j] == '\r') {
				j++
			}
			if j < len(b) && (b[j] == '}' || b[j] == ']') {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}
