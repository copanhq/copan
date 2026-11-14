// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package lockfile reads dependency lock files in an application directory
// and turns them into packages with PURLs (https://github.com/package-url/purl-spec),
// the identifiers OSV.dev is queried with.
//
// Supported:
//
//	PHP:    composer.lock (+ composer.json)
//	npm:    package-lock.json v1-v3, pnpm-lock.yaml v5-v9, yarn.lock (Yarn 1 and 2+),
//	        bun.lock (+ package.json)
//	Python: requirements.txt, poetry.lock, uv.lock (+ pyproject.toml),
//	        Pipfile.lock (+ Pipfile)
//
// bun.lockb (binary) is detected and reported as not parsed.
package lockfile

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io/fs"
	"path"
	"slices"
	"strings"
)

const maxLockSize = 64 << 20 // big monorepo package-lock.json files reach tens of MB

type Ecosystem string

const (
	Composer Ecosystem = "composer"
	NPM      Ecosystem = "npm"
	PyPI     Ecosystem = "pypi"
)

type Package struct {
	Ecosystem Ecosystem `json:"ecosystem"`
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	PURL      string    `json:"purl"`
	Direct    bool      `json:"direct,omitempty"` // listed in the manifest (composer.json, package.json, requirements.in)
	Dev       bool      `json:"dev,omitempty"`    // only needed for development
}

type Result struct {
	Files    []string  `json:"files"`          // lock files read, absolute paths
	Hash     string    `json:"hash,omitempty"` // "sha256:…" over the lock files; changes on every deploy that changes deps
	Packages []Package `json:"packages"`
	Warnings []string  `json:"warnings"`
}

// parser reads one lock file. manifest is read by the parser itself if it needs one.
type parser struct {
	file  string
	parse func(fsys fs.FS, dir string, lock []byte) ([]Package, []string, error)
}

var parsers = []parser{
	{"composer.lock", parseComposer},
	{"package-lock.json", parseNPM},
	{"pnpm-lock.yaml", parsePNPM},
	{"yarn.lock", parseYarn},
	{"bun.lock", parseBun},
	{"requirements.txt", parseRequirements},
	{"poetry.lock", parsePoetry},
	{"uv.lock", parseUV},
	{"Pipfile.lock", parsePipfileLock},
}

// Detected but not parsed: reported so the gap is visible in the dashboard.
// The hint is skipped when the file named in skipIf exists.
var unsupported = []struct{ file, hint, skipIf string }{
	{"bun.lockb", "binary format; run `bun install --save-text-lockfile` once to write bun.lock", "bun.lock"},
}

// Scan reads every known lock file directly in dir (an absolute path inside
// fsys). It never fails: unreadable or malformed files become warnings.
func Scan(fsys fs.FS, dir string) Result {
	res := Result{Files: []string{}, Packages: []Package{}, Warnings: []string{}}
	h := newLockHasher()

	for _, p := range parsers {
		name := path.Join(dir, p.file)
		data, err := readFile(fsys, name)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				res.Warnings = append(res.Warnings, p.file+": permission denied")
			} else if !isNotExist(err) {
				res.Warnings = append(res.Warnings, fmt.Sprintf("%s: %v", p.file, err))
			}
			continue
		}
		res.Files = append(res.Files, name)
		h.add(p.file, data)

		pkgs, warns, err := p.parse(fsys, dir, data)
		for _, w := range warns {
			res.Warnings = append(res.Warnings, p.file+": "+w)
		}
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: %v", p.file, err))
			continue
		}
		res.Packages = append(res.Packages, pkgs...)
	}
	for _, u := range unsupported {
		if !exists(fsys, path.Join(dir, u.file)) || u.skipIf != "" && exists(fsys, path.Join(dir, u.skipIf)) {
			continue
		}
		res.Warnings = append(res.Warnings, fmt.Sprintf("%s found but not parsed (%s); its packages are missing from the inventory", u.file, u.hint))
	}

	res.Hash = h.sum()
	res.Packages = dedupe(res.Packages)
	return res
}

// Hash returns the hash Scan would report for dir, reading the lock files but
// not parsing them: cheap enough to poll for deploys. "" when there are none.
func Hash(fsys fs.FS, dir string) string {
	h := newLockHasher()
	for _, p := range parsers {
		if data, err := readFile(fsys, path.Join(dir, p.file)); err == nil {
			h.add(p.file, data)
		}
	}
	return h.sum()
}

// lockHasher is the one definition of the lock hash, shared by Scan and Hash.
type lockHasher struct {
	h hash.Hash
	n int
}

func newLockHasher() *lockHasher { return &lockHasher{h: sha256.New()} }

func (l *lockHasher) add(file string, data []byte) {
	fmt.Fprintf(l.h, "%s\x00%d\x00", file, len(data))
	l.h.Write(data)
	l.n++
}

func (l *lockHasher) sum() string {
	if l.n == 0 {
		return ""
	}
	return "sha256:" + hex.EncodeToString(l.h.Sum(nil))
}

// Find returns the version of the named package, e.g. Find(pkgs, Composer, "laravel/framework").
func Find(pkgs []Package, eco Ecosystem, name string) (Package, bool) {
	for _, p := range pkgs {
		if p.Ecosystem == eco && p.Name == name {
			return p, true
		}
	}
	return Package{}, false
}

// dedupe merges the same name@version found at several places (npm nests
// copies): direct if any copy is direct, dev only if every copy is dev.
// Output is sorted for stable reports.
func dedupe(pkgs []Package) []Package {
	byPURL := make(map[string]int, len(pkgs))
	out := make([]Package, 0, len(pkgs))
	for _, p := range pkgs {
		if i, ok := byPURL[p.PURL]; ok {
			out[i].Direct = out[i].Direct || p.Direct
			out[i].Dev = out[i].Dev && p.Dev
			continue
		}
		byPURL[p.PURL] = len(out)
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b Package) int {
		return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	})
	return out
}

// PURL builds a package URL. Name and version are percent-encoded per the
// purl spec; the npm scope's "@" becomes "%40".
func PURL(eco Ecosystem, name, version string) string {
	var b strings.Builder
	b.WriteString("pkg:")
	b.WriteString(string(eco))
	b.WriteByte('/')
	for i, seg := range strings.Split(name, "/") {
		if i > 0 {
			b.WriteByte('/')
		}
		b.WriteString(escape(seg))
	}
	if version != "" {
		b.WriteByte('@')
		b.WriteString(escape(version))
	}
	return b.String()
}

func escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '-' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func readFile(fsys fs.FS, name string) ([]byte, error) {
	fi, err := fs.Stat(fsys, toFS(name))
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("is a directory")
	}
	if fi.Size() > maxLockSize {
		return nil, fmt.Errorf("%d bytes, larger than the %d limit", fi.Size(), maxLockSize)
	}
	return fs.ReadFile(fsys, toFS(name))
}

func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }

func exists(fsys fs.FS, name string) bool {
	_, err := fs.Stat(fsys, toFS(name))
	return err == nil
}

// toFS converts an absolute path to an fs.FS name: "/var/www" → "var/www".
func toFS(name string) string {
	name = strings.TrimPrefix(path.Clean(name), "/")
	if name == "" {
		return "."
	}
	return name
}
