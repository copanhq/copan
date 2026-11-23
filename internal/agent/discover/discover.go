// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package discover turns nginx configuration plus the filesystem into a list
// of sites: domains, application path, stack and runtime versions.
//
// Everything is read through an fs.FS whose root is the scanned host's "/",
// so tests (and `copan-agent scan --root`) can point it at a copied tree.
package discover

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/copanhq/copan/internal/agent/config"
	"github.com/copanhq/copan/internal/agent/lockfile"
	"github.com/copanhq/copan/internal/agent/nginx"
)

const (
	DefaultNginxConf = "/etc/nginx/nginx.conf"

	// StackUnknown: nginx serves something, but no stack markers were found.
	StackUnknown config.Stack = "unknown"

	// How many parent directories above a root/alias are searched for stack markers.
	// /var/www/app-front/.next/static/ → .next → app-front needs 2.
	maxWalkUp = 3

	SourceNginx       = "nginx"
	SourceConfig      = "config"
	SourceNginxConfig = "nginx+config"
)

type Options struct {
	NginxConf string        // default DefaultNginxConf
	Overrides []config.Site // sites[] from agent.yaml
	Packages  bool          // read lock files: packages, framework version, lock hash
}

type Result struct {
	Sites    []Site   `json:"sites"`
	Warnings []string `json:"warnings"` // host-level: nginx parse problems etc.
	// The nginx configuration the sites came from; zero when there is none.
	Nginx nginx.Config `json:"-"`
}

type Site struct {
	Domains   []string          `json:"domains"`            // checkable hostnames, lowercased
	Patterns  []string          `json:"patterns,omitempty"` // *.x, x.*, ~regex: served, but can't be probed
	Path      string            `json:"path"`               // application root; "" when unknown
	Stack     config.Stack      `json:"stack"`
	Runtime   map[string]string `json:"runtime,omitempty"` // php: "8.2", python: "3.12.8", node: from override
	Backends  []Backend         `json:"backends,omitempty"`
	HealthURL string            `json:"health_url,omitempty"`
	Source    string            `json:"source"`

	FrameworkVersion string             `json:"framework_version,omitempty"` // laravel/framework, django, next
	LockHash         string             `json:"lock_hash,omitempty"`         // changes when dependencies change: deploy detected
	LockFiles        []string           `json:"lock_files,omitempty"`
	Packages         []lockfile.Package `json:"packages,omitempty"`

	NginxFiles  []string     `json:"nginx_files,omitempty"`
	ModSecurity *ModSecurity `json:"modsecurity,omitempty"` // nil when no nginx server block serves the site
	// Logs of the site's server blocks (package nginxlog tails them).
	AccessLogs []nginx.AccessLog `json:"access_logs,omitempty"`
	ErrorLogs  []nginx.ErrorLog  `json:"error_logs,omitempty"`
	Warnings   []string          `json:"warnings"`

	hints   []string // reasons the path is unknown; dropped if an override sets it
	blocked bool     // Path is set but the agent may not read it: skip probes that would only repeat that
}

type Backend struct {
	Kind string `json:"kind"` // fastcgi | proxy | uwsgi
	Addr string `json:"addr"` // unix:/run/php/php8.2-fpm.sock, 127.0.0.1:3000
}

// Discover never fails because of one bad site: problems become warnings.
// It returns an error only when nginx.conf exists but cannot be parsed at all.
func Discover(fsys fs.FS, opts Options) (Result, error) {
	conf := cmp.Or(opts.NginxConf, DefaultNginxConf)
	d := &discoverer{fsys: fsys, byKey: map[string]*Site{}, packages: opts.Packages, prefix: path.Dir(conf), rules: map[string]rulesInfo{}}
	res := Result{Sites: []Site{}, Warnings: []string{}}

	dirs, pw, err := nginx.Parse(fsys, conf)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		res.Warnings = append(res.Warnings, conf+" not found, nginx discovery skipped")
	case err != nil:
		return Result{}, err
	default:
		cfg, ew := nginx.Extract(dirs)
		res.Nginx = cfg
		for _, w := range slices.Concat(pw, ew) {
			res.Warnings = append(res.Warnings, w.String())
		}
		for _, srv := range cfg.Servers {
			d.addServer(srv)
		}
		d.resolveUpstreams(opts.Overrides)
		res.Warnings = append(res.Warnings, d.warnings...)
	}

	d.applyOverrides(opts.Overrides)
	for _, s := range d.sites {
		d.finalize(s)
		res.Sites = append(res.Sites, *s)
	}
	slices.SortStableFunc(res.Sites, func(a, b Site) int {
		return cmp.Or(
			cmp.Compare(firstName(a), firstName(b)),
			cmp.Compare(a.Path, b.Path),
			cmp.Compare(a.Stack, b.Stack),
		)
	})
	return res, nil
}

type discoverer struct {
	fsys     fs.FS
	packages bool
	prefix   string               // nginx conf dir; relative modsecurity_rules_file paths resolve here
	rules    map[string]rulesInfo // ModSecurity rules files already read, by absolute path
	reading  []string             // rules files being read, for Include cycles
	warnings []string             // host-level, deduplicated
	sites    []*Site              // in discovery order
	byKey    map[string]*Site     // grouping key → site
}

// app is one application found behind a server block. A block can hold more
// than one: Laravel via PHP-FPM on /api plus Next.js via proxy_pass on /.
type app struct {
	path     string
	stack    config.Stack
	family   string // "php" (fastcgi) or "upstream" (proxy/uwsgi) for apps without a path
	backends []Backend
}

func (d *discoverer) addServer(srv nginx.Server) {
	domains, patterns := splitNames(srv.Names)
	if len(domains) == 0 && len(patterns) == 0 {
		return // catch-all: server_name _ / ""
	}
	if len(patterns) == 0 && !slices.ContainsFunc(domains, func(n string) bool { return !isLoopbackName(n) }) {
		return // localhost-only: stub_status and friends
	}

	var apps []*app
	var hints []string
	for _, p := range srv.Paths {
		if strings.Contains(p.Location, ".well-known/acme-challenge") {
			continue // ACME webroot, not the application
		}
		dir := path.Clean(p.Path)
		if err := d.access(dir); err != nil {
			if be, ok := errors.AsType[*blockedError](err); ok {
				hints = append(hints, fmt.Sprintf("%s %s: %s", p.Kind, p.Path, be.hint()))
			} else {
				hints = append(hints, fmt.Sprintf("%s %s does not exist", p.Kind, p.Path))
			}
			continue
		}
		appPath, stack := d.findApp(dir)
		if stack == "" {
			hints = append(hints, fmt.Sprintf("no laravel/django/nextjs markers within %d levels above %s %s", maxWalkUp, p.Kind, p.Path))
			continue
		}
		if !slices.ContainsFunc(apps, func(a *app) bool { return a.path == appPath }) {
			apps = append(apps, &app{path: appPath, stack: stack})
		}
	}

	for _, b := range srv.Backends {
		a := attach(&apps, b.Kind)
		for _, addr := range b.Addrs {
			be := Backend{Kind: b.Kind, Addr: addr}
			if !slices.Contains(a.backends, be) {
				a.backends = append(a.backends, be)
			}
		}
	}

	if len(apps) == 0 {
		if len(hints) == 0 {
			return // no content left after dropping the ACME webroot: a redirect block
		}
		apps = append(apps, &app{stack: StackUnknown, family: "static"})
	}

	ms := d.serverModSec(srv)
	for _, a := range apps {
		key := groupKey(a, domains, patterns)
		s, ok := d.byKey[key]
		if !ok {
			s = &Site{Path: a.path, Stack: a.stack, Source: SourceNginx, Runtime: map[string]string{}}
			d.byKey[key] = s
			d.sites = append(d.sites, s)
		}
		s.Domains = appendUnique(s.Domains, domains...)
		s.Patterns = appendUnique(s.Patterns, patterns...)
		s.NginxFiles = appendUnique(s.NginxFiles, srv.File)
		s.AccessLogs = appendUnique(s.AccessLogs, srv.AccessLogs...)
		s.ErrorLogs = appendUnique(s.ErrorLogs, srv.ErrorLogs...)
		s.ModSecurity = mergeModSec(s.ModSecurity, ms)
		for _, b := range a.backends {
			if !slices.Contains(s.Backends, b) {
				s.Backends = append(s.Backends, b)
			}
		}
		if a.path == "" {
			s.hints = appendUnique(s.hints, hints...)
		}
	}
}

// attach returns the app a backend belongs to: PHP-FPM goes to the Laravel
// app, proxy/uwsgi to the Django or Next.js app. Without one, the backend gets
// its own path-less app, so a mixed block yields two apps.
func attach(apps *[]*app, kind string) *app {
	family := "upstream"
	if kind == "fastcgi" {
		family = "php"
	}
	for _, a := range *apps {
		switch {
		case family == "php" && a.stack == config.StackLaravel,
			family == "upstream" && (a.stack == config.StackDjango || a.stack == config.StackNextJS),
			a.path == "" && a.family == family:
			return a
		}
	}
	a := &app{stack: StackUnknown, family: family}
	*apps = append(*apps, a)
	return a
}

// groupKey decides which server blocks describe the same site. With a path,
// the path is the identity (80 + 443 blocks, www aliases). Without one,
// proxied apps are identified by their upstream address; PHP-FPM sockets are
// shared between sites, so path-less PHP apps are identified by domain.
func groupKey(a *app, domains, patterns []string) string {
	if a.path != "" {
		return "path:" + a.path
	}
	name := firstOf(domains, patterns)
	if a.family == "upstream" && len(a.backends) > 0 {
		addrs := make([]string, len(a.backends))
		for i, b := range a.backends {
			addrs[i] = b.Addr
		}
		slices.Sort(addrs)
		return "upstream:" + strings.Join(addrs, ",")
	}
	return a.family + ":" + name
}

func (d *discoverer) applyOverrides(overrides []config.Site) {
	for _, o := range overrides {
		s := d.pick(o)
		if s == nil {
			s = &Site{Domains: []string{o.Domain}, Stack: StackUnknown, Source: SourceConfig, Runtime: map[string]string{}}
			d.sites = append(d.sites, s)
		} else {
			s.Source = SourceNginxConfig
		}

		if o.Path != "" {
			s.Path = path.Clean(o.Path)
			s.hints = nil
			err := d.access(s.Path)
			be, blocked := errors.AsType[*blockedError](err)
			s.blocked = blocked
			switch detected := d.stackAt(s.Path); {
			case blocked:
				s.Warnings = append(s.Warnings, fmt.Sprintf("agent.yaml path %s is not readable: %s", s.Path, be.hint()))
			case err != nil:
				s.Warnings = append(s.Warnings, fmt.Sprintf("agent.yaml path %s does not exist", s.Path))
			case o.Stack == "" && detected != "":
				s.Stack = detected
			case o.Stack != "" && detected != "" && detected != o.Stack:
				s.Warnings = append(s.Warnings, fmt.Sprintf("agent.yaml says stack %s, but %s looks like %s", o.Stack, s.Path, detected))
			}
		}
		if o.Stack != "" {
			s.Stack = o.Stack
		}
		if o.HealthURL != "" {
			s.HealthURL = o.HealthURL
		}
		maps.Copy(s.Runtime, o.Runtime) // override wins; finalize only fills missing keys
	}
}

// pick finds the discovered site an override refers to. A domain can belong
// to several sites (mixed block), so prefer the same path, then the same
// stack, then one whose path is still unknown.
func (d *discoverer) pick(o config.Site) *Site {
	var cands []*Site
	for _, s := range d.sites {
		if slices.Contains(s.Domains, o.Domain) {
			cands = append(cands, s)
		}
	}
	for _, match := range []func(*Site) bool{
		func(s *Site) bool { return o.Path != "" && s.Path == path.Clean(o.Path) },
		func(s *Site) bool { return o.Stack != "" && s.Stack == o.Stack },
		func(s *Site) bool { return s.Path == "" },
	} {
		if i := slices.IndexFunc(cands, match); i >= 0 {
			return cands[i]
		}
	}
	if len(cands) > 0 {
		return cands[0]
	}
	return nil
}

var phpSocketRe = regexp.MustCompile(`php(\d+\.\d+)`)

func (d *discoverer) finalize(s *Site) {
	if s.Path == "" {
		s.Warnings = append(s.Warnings, s.hints...)
		s.Warnings = append(s.Warnings, "application path unknown: add a sites[] entry with domain and path to agent.yaml")
	}

	// PHP version from the FPM socket name: /run/php/php8.2-fpm.sock.
	if _, set := s.Runtime["php"]; !set {
		var versions, unknown []string
		for _, b := range s.Backends {
			if b.Kind != "fastcgi" {
				continue
			}
			if m := phpSocketRe.FindStringSubmatch(b.Addr); m != nil && strings.HasPrefix(b.Addr, "unix:") {
				versions = appendUnique(versions, m[1])
			} else {
				unknown = append(unknown, b.Addr)
			}
		}
		switch {
		case len(versions) > 1:
			s.Warnings = append(s.Warnings, fmt.Sprintf("several PHP-FPM versions in use (%s), reporting %s", strings.Join(versions, ", "), versions[0]))
			fallthrough
		case len(versions) == 1:
			s.Runtime["php"] = versions[0]
		case len(unknown) > 0:
			s.Warnings = append(s.Warnings, fmt.Sprintf("PHP version unknown: php-fpm at %s does not name it; set runtime.php in agent.yaml", unknown[0]))
		}
	}

	if _, set := s.Runtime["python"]; !set && s.Stack == config.StackDjango && s.Path != "" && !s.blocked {
		if v, ok := d.pythonVersion(s.Path); ok {
			s.Runtime["python"] = v
		} else {
			s.Warnings = append(s.Warnings, "Python version unknown: no venv/, .venv/ or env/ with pyvenv.cfg in "+s.Path)
		}
	}

	if d.packages && s.Path != "" && !s.blocked {
		d.readPackages(s)
	}

	if len(s.Runtime) == 0 {
		s.Runtime = nil
	}
	if s.Warnings == nil {
		s.Warnings = []string{}
	}
	if s.Domains == nil {
		s.Domains = []string{}
	}
}

// The package that carries a stack's framework version.
var frameworkPackage = map[config.Stack]struct {
	eco  lockfile.Ecosystem
	name string
}{
	config.StackLaravel: {lockfile.Composer, "laravel/framework"},
	config.StackDjango:  {lockfile.PyPI, "django"},
	config.StackNextJS:  {lockfile.NPM, "next"},
}

func (d *discoverer) readPackages(s *Site) {
	r := lockfile.Scan(d.fsys, s.Path)
	s.LockFiles, s.LockHash, s.Packages = r.Files, r.Hash, r.Packages
	s.Warnings = append(s.Warnings, r.Warnings...)

	fw, ok := frameworkPackage[s.Stack]
	switch {
	case !ok:
	case len(r.Files) == 0:
		s.Warnings = append(s.Warnings, "no lock file in "+s.Path+"; packages and framework version unknown")
	default:
		if p, found := lockfile.Find(r.Packages, fw.eco, fw.name); found {
			s.FrameworkVersion = p.Version
		} else {
			s.Warnings = append(s.Warnings, fw.name+" not found in "+strings.Join(r.Files, ", "))
		}
	}
}

// findApp walks up from dir looking for stack markers.
func (d *discoverer) findApp(dir string) (string, config.Stack) {
	for range maxWalkUp + 1 {
		if st := d.stackAt(dir); st != "" {
			return dir, st
		}
		if dir == "/" {
			break
		}
		dir = path.Dir(dir)
	}
	return "", ""
}

// stackAt reports the stack whose markers are directly in dir, or "".
func (d *discoverer) stackAt(dir string) config.Stack {
	switch {
	case d.exists(path.Join(dir, "artisan")) &&
		(d.exists(path.Join(dir, "composer.json")) || d.exists(path.Join(dir, "composer.lock"))):
		return config.StackLaravel
	case d.exists(path.Join(dir, "manage.py")):
		return config.StackDjango
	}
	for _, f := range []string{"next.config.js", "next.config.mjs", "next.config.ts", "next.config.cjs"} {
		if d.exists(path.Join(dir, f)) {
			return config.StackNextJS
		}
	}
	return ""
}

var pyVersionRe = regexp.MustCompile(`^\d+\.\d+(\.\d+)?`)

// pythonVersion reads pyvenv.cfg: "version = 3.11.2" (venv) or
// "version_info = 3.12.8" (uv, virtualenv: "3.11.2.final.0").
func (d *discoverer) pythonVersion(app string) (string, bool) {
	for _, venv := range []string{"venv", ".venv", "env"} {
		data, err := fs.ReadFile(d.fsys, toFS(path.Join(app, venv, "pyvenv.cfg")))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			k, v, ok := strings.Cut(sc.Text(), "=")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "version", "version_info":
				if m := pyVersionRe.FindString(strings.TrimSpace(v)); m != "" {
					return m, true
				}
			}
		}
	}
	return "", false
}

func (d *discoverer) exists(p string) bool {
	_, err := fs.Stat(d.fsys, toFS(p))
	return err == nil
}

// splitNames separates probe-able hostnames from wildcard/regex names.
// ".example.com" means example.com plus *.example.com.
func splitNames(names []string) (domains, patterns []string) {
	for _, n := range names {
		if strings.HasPrefix(n, "~") {
			patterns = appendUnique(patterns, n) // regex: case matters (\d vs \D)
			continue
		}
		n = strings.ToLower(n)
		switch {
		case n == "" || n == "_":
		case strings.HasPrefix(n, "."):
			domains = appendUnique(domains, n[1:])
			patterns = appendUnique(patterns, "*"+n)
		case strings.Contains(n, "*"):
			patterns = appendUnique(patterns, n)
		default:
			domains = appendUnique(domains, n)
		}
	}
	return domains, patterns
}

func isLoopbackName(n string) bool {
	switch n {
	case "localhost", "127.0.0.1", "::1", "[::1]":
		return true
	}
	return false
}

func appendUnique[T comparable](dst []T, vals ...T) []T {
	for _, v := range vals {
		if !slices.Contains(dst, v) {
			dst = append(dst, v)
		}
	}
	return dst
}

func firstOf(a, b []string) string {
	if len(a) > 0 {
		return a[0]
	}
	if len(b) > 0 {
		return b[0]
	}
	return ""
}

func firstName(s Site) string { return firstOf(s.Domains, s.Patterns) }

// toFS converts an absolute path to an fs.FS name: "/var/www" → "var/www".
func toFS(name string) string {
	name = strings.TrimPrefix(path.Clean(name), "/")
	if name == "" {
		return "."
	}
	return name
}
