// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package discover

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/copanhq/copan/internal/agent/config"
)

// A Next.js app behind proxy_pass http://127.0.0.1:3000 has no path in the
// nginx config. Nearly all of them run under pm2, so the port is followed to
// the pm2 app that serves it and from there to its directory.
//
// The agent runs as an unprivileged user without capabilities, so another
// user's /proc/<pid>/cwd and /proc/<pid>/fd are off limits. It reads instead:
//
//   - /proc/net/tcp, tcp6 (world-readable): the uid listening on the port;
//   - /etc/passwd: that uid's home;
//   - <home>/.pm2/dump.pm2, written by `pm2 save` (part of every `pm2 startup`
//     setup): each app's cwd, script, args, PORT and Node version.
//
// A dump also holds every app's environment, secrets included. Only the keys
// below are taken from it; nothing else leaves this file.

const pm2Dump = ".pm2/dump.pm2"

// The port `next start` listens on when neither -p nor PORT is given.
const nextDefaultPort = 3000

type pm2App struct {
	Name     string
	Dump     string // the dump.pm2 the app is listed in
	Home     string // the home that holds it
	Dir      string // app root: stack markers, else package.json; "" when neither is found
	Stack    config.Stack
	Node     string
	Ports    []int
	Implicit bool   // Ports is next start's default, not configured
	hint     string // why Dir is empty
	cwd      string // pm_cwd
	exec     string // pm_exec_path: the script, or a binary such as /usr/bin/npm
}

// pm2State is read once per Discover, and only when a site needs it.
type pm2State struct {
	listeners map[int]int      // TCP port in LISTEN state → uid of the socket owner
	homes     map[int][]string // uid → home directories
	apps      []pm2App
	dumps     []string       // dump files read
	blocked   map[int]string // uid → why its pm2 home can't be read
	unsaved   map[int]string // uid → pm2 home with no dump.pm2
}

// resolveUpstreams gives path-less proxied sites the directory of the pm2 app
// listening on their loopback port, and Next.js sites the Node version pm2
// runs them with. Sites that agent.yaml gives a path are left to the override.
func (d *discoverer) resolveUpstreams(overrides []config.Site) {
	var st *pm2State
	load := func() *pm2State {
		if st == nil {
			st = d.loadPM2()
		}
		return st
	}
	for _, s := range slices.Clone(d.sites) {
		ports := loopbackPorts(s.Backends)
		switch {
		case len(ports) == 0 || overridden(s, overrides):
		case s.Path == "":
			d.resolveSite(s, ports, load())
		case s.Stack == config.StackNextJS:
			if i := slices.IndexFunc(load().apps, func(a pm2App) bool { return a.Dir == s.Path && a.Node != "" }); i >= 0 {
				s.Runtime["node"] = st.apps[i].Node
			}
		}
	}
}

func overridden(s *Site, overrides []config.Site) bool {
	return slices.ContainsFunc(overrides, func(o config.Site) bool {
		return o.Path != "" && slices.Contains(s.Domains, o.Domain)
	})
}

func (d *discoverer) resolveSite(s *Site, ports []int, st *pm2State) {
	for _, port := range ports {
		uid, listening := st.listeners[port]
		cands := st.match(port, uid, listening)
		switch len(cands) {
		case 0:
			if h := st.noMatch(port, uid, listening); h != "" {
				s.hints = appendUnique(s.hints, h)
			}
			continue
		case 1:
		default:
			var list []string
			for _, a := range cands {
				list = append(list, fmt.Sprintf("%s (%s)", a.Name, cmp.Or(a.Dir, a.Home)))
			}
			s.hints = appendUnique(s.hints, fmt.Sprintf("port %d: several pm2 apps could serve it: %s", port, strings.Join(list, ", ")))
			continue
		}

		a := cands[0]
		if a.Dir == "" {
			s.hints = appendUnique(s.hints, fmt.Sprintf("pm2 app %q (%s) serves port %d, but %s", a.Name, a.Dump, port, a.hint))
			continue
		}
		if a.Node != "" {
			if _, set := s.Runtime["node"]; !set {
				s.Runtime["node"] = a.Node
			}
		}
		d.setPath(s, a.Dir, a.Stack)
		return
	}
}

// setPath gives a path-less site its directory, merging it into the site that
// already has that path (another server block proxying to the same app).
func (d *discoverer) setPath(s *Site, dir string, stack config.Stack) {
	s.hints = nil
	if dst, ok := d.byKey["path:"+dir]; ok && dst != s {
		dst.Domains = appendUnique(dst.Domains, s.Domains...)
		dst.Patterns = appendUnique(dst.Patterns, s.Patterns...)
		dst.NginxFiles = appendUnique(dst.NginxFiles, s.NginxFiles...)
		dst.AccessLogs = appendUnique(dst.AccessLogs, s.AccessLogs...)
		dst.ErrorLogs = appendUnique(dst.ErrorLogs, s.ErrorLogs...)
		dst.Backends = appendUnique(dst.Backends, s.Backends...)
		dst.ModSecurity = mergeModSec(dst.ModSecurity, s.ModSecurity)
		for k, v := range s.Runtime {
			if _, set := dst.Runtime[k]; !set {
				dst.Runtime[k] = v
			}
		}
		d.sites = slices.DeleteFunc(d.sites, func(x *Site) bool { return x == s })
		return
	}
	s.Path, s.Stack = dir, cmp.Or(stack, StackUnknown)
	d.byKey["path:"+dir] = s
}

// match returns the pm2 apps that serve port, one per directory. The
// listening uid's own dumps go first: a dump is only as fresh as the last
// pm2 save, and another user's may still list an app that moved away. Apps
// configured with the port beat those only assumed to use Next's default.
func (st *pm2State) match(port, uid int, listening bool) []pm2App {
	pick := func(own, implicit bool) []pm2App {
		var out []pm2App
		for _, a := range st.apps {
			if a.Implicit != implicit || !slices.Contains(a.Ports, port) {
				continue
			}
			if own && !slices.Contains(st.homes[uid], a.Home) {
				continue
			}
			if !slices.ContainsFunc(out, func(b pm2App) bool { return b.Dir == a.Dir && b.Dir != "" }) {
				out = append(out, a)
			}
		}
		return out
	}
	for _, own := range []bool{true, false} {
		if own && !listening {
			continue
		}
		for _, implicit := range []bool{false, true} {
			if c := pick(own, implicit); len(c) > 0 {
				return c
			}
		}
	}
	return nil
}

// noMatch explains why no pm2 app was found for port, as concretely as the
// listener and the readable dumps allow.
func (st *pm2State) noMatch(port, uid int, listening bool) string {
	if listening {
		who := "uid " + strconv.Itoa(uid)
		if h := st.homes[uid]; len(h) > 0 {
			who += " (" + h[0] + ")"
		}
		switch {
		case st.blocked[uid] != "":
			return fmt.Sprintf("port %d is served by %s, whose pm2 dump can't be read: %s", port, who, st.blocked[uid])
		case st.unsaved[uid] != "":
			return fmt.Sprintf("port %d is served by %s, but %s has no dump.pm2: run pm2 save as that user", port, who, st.unsaved[uid])
		}
		if len(st.dumps) > 0 {
			return fmt.Sprintf("port %d is served by %s, but no pm2 app in %s uses it", port, who, strings.Join(st.dumps, ", "))
		}
		return fmt.Sprintf("port %d is served by %s, not found in any pm2 dump", port, who)
	}
	if len(st.dumps) > 0 {
		return fmt.Sprintf("nothing listens on port %d and no pm2 app in %s uses it", port, strings.Join(st.dumps, ", "))
	}
	// Nothing to go on: no listener (app down, or no /proc) and no pm2 at all.
	// Name unreadable homes of root and regular users, where pm2 usually lives.
	var bl []string
	for _, u := range sortedKeys(st.blocked) {
		if u == 0 || u >= 1000 {
			bl = append(bl, st.blocked[u])
		}
	}
	if len(bl) > 0 {
		return fmt.Sprintf("port %d: no readable pm2 dump; %s", port, strings.Join(bl, "; "))
	}
	return ""
}

func (d *discoverer) loadPM2() *pm2State {
	st := &pm2State{
		listeners: d.listeners(),
		homes:     map[int][]string{},
		blocked:   map[int]string{},
		unsaved:   map[int]string{},
	}
	seen := map[string]bool{}
	for _, u := range d.passwd() {
		st.homes[u.uid] = appendUnique(st.homes[u.uid], u.home)
		if seen[u.home] {
			continue
		}
		seen[u.home] = true
		pm2Home := path.Join(u.home, ".pm2")
		if err := d.access(pm2Home); err != nil {
			if be, ok := errors.AsType[*blockedError](err); ok {
				st.blocked[u.uid] = be.hint()
			}
			continue
		}
		dump := path.Join(u.home, pm2Dump)
		data, err := fs.ReadFile(d.fsys, toFS(dump))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			st.unsaved[u.uid] = pm2Home
			continue
		case errors.Is(err, fs.ErrPermission):
			st.blocked[u.uid] = fmt.Sprintf("the agent cannot read %s (permission denied); run setfacl -m u:copan:r %s", dump, dump)
			continue
		case err != nil:
			d.warn("%s: %v", dump, err)
			continue
		}
		apps, err := parsePM2Dump(data)
		if err != nil {
			d.warn("%s: %v", dump, err)
			continue
		}
		st.dumps = append(st.dumps, dump)
		for _, a := range apps {
			a.Dump, a.Home = dump, u.home
			d.locate(&a)
			if len(a.Ports) == 0 && a.Stack == config.StackNextJS {
				a.Ports, a.Implicit = []int{nextDefaultPort}, true
			}
			st.apps = append(st.apps, a)
		}
	}
	return st
}

// pm2Entry holds the dump fields locate needs; see parsePM2Dump.
type pm2Entry struct {
	name, cwd, exec, interpreter, nodeVersion string
	args                                      []string
	port                                      json.RawMessage
}

// parsePM2Dump reads `pm2 save` output: a JSON array of pm2_env objects.
// Entries are decoded as raw maps and only exact keys are taken: the app's
// environment is merged into the same object, and a case-insensitive struct
// decode would let an env var named NAME or ARGS overwrite the real field.
func parsePM2Dump(data []byte) ([]pm2App, error) {
	var raw []map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("not a pm2 dump: %w", err)
	}
	var apps []pm2App
	for _, m := range raw {
		e := pm2Entry{
			name:        jsonString(m["name"]),
			cwd:         jsonString(m["pm_cwd"]),
			exec:        jsonString(m["pm_exec_path"]),
			interpreter: jsonString(m["exec_interpreter"]),
			nodeVersion: jsonString(m["node_version"]),
			args:        jsonArgs(m["args"]),
			port:        m["PORT"],
		}
		if env := m["env"]; len(env) > 0 {
			var em map[string]json.RawMessage
			if json.Unmarshal(env, &em) == nil && len(em["PORT"]) > 0 {
				e.port = em["PORT"]
			}
		}
		if e.cwd == "" && e.exec == "" {
			continue
		}
		a := pm2App{Name: e.name, Node: nodeVersion(e.interpreter, e.nodeVersion), Ports: argPorts(e.args), cwd: e.cwd, exec: e.exec}
		if p, ok := parsePort(jsonString(e.port)); ok && !slices.Contains(a.Ports, p) {
			a.Ports = append(a.Ports, p)
		}
		apps = append(apps, a)
	}
	return apps, nil
}

// locate finds the app root of a dump entry. The script comes first: an app
// started by absolute path from elsewhere has a meaningless cwd. A script
// inside node_modules (next, npm-cli.js) stands for the directory above it.
func (d *discoverer) locate(a *pm2App) {
	cwd, exec := a.cwd, a.exec
	var dirs []string
	if path.IsAbs(exec) {
		if i := strings.Index(exec, "/node_modules/"); i >= 0 {
			dirs = append(dirs, exec[:i])
		} else {
			dirs = append(dirs, path.Dir(exec))
		}
	}
	if path.IsAbs(cwd) {
		dirs = appendUnique(dirs, path.Clean(cwd))
	}
	for _, dir := range dirs {
		if p, st := d.findApp(dir); st != "" {
			a.Dir, a.Stack = p, st
			return
		}
	}
	// Not Laravel/Django/Next.js, but still a Node app with a lock file to read.
	for _, dir := range dirs {
		if dir != "/" && d.exists(path.Join(dir, "package.json")) {
			a.Dir = dir
			return
		}
	}
	for _, dir := range dirs {
		if be, ok := errors.AsType[*blockedError](d.access(dir)); ok {
			a.hint = be.hint()
			return
		}
	}
	a.hint = fmt.Sprintf("no laravel/django/nextjs markers or package.json in %s", strings.Join(dirs, " or "))
}

var nvmNodeRe = regexp.MustCompile(`/v?(\d+\.\d+\.\d+)/bin/node$`)

// nodeVersion: node_version is the pm2 daemon's Node. It is the app's only
// when the app runs under the default interpreter (or a binary such as npm
// that finds node on the same PATH); an nvm interpreter path names its own.
func nodeVersion(interpreter, daemon string) string {
	if m := nvmNodeRe.FindStringSubmatch(interpreter); m != nil {
		return m[1]
	}
	switch interpreter {
	case "", "node", "none":
		return strings.TrimPrefix(daemon, "v")
	}
	return ""
}

// argPorts reads the port from the usual flags: next start -p 3100 / --port,
// gunicorn -b 127.0.0.1:8000 / --bind, in both "flag value" and "flag=value" form.
func argPorts(args []string) []int {
	var ports []int
	for i, a := range args {
		flag, val, inline := strings.Cut(a, "=")
		if !inline {
			if i+1 >= len(args) {
				continue
			}
			val = args[i+1]
		}
		switch flag {
		case "-p", "--port":
		case "-b", "--bind":
			i := strings.LastIndexByte(val, ':')
			if i < 0 {
				continue
			}
			val = val[i+1:]
		default:
			continue
		}
		if p, ok := parsePort(val); ok && !slices.Contains(ports, p) {
			ports = append(ports, p)
		}
	}
	return ports
}

func parsePort(s string) (int, bool) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	return p, err == nil && p > 0 && p < 65536
}

// jsonString returns a JSON string, or a number's literal text (PORT: 3100).
func jsonString(v json.RawMessage) string {
	var s string
	if json.Unmarshal(v, &s) == nil {
		return s
	}
	var n json.Number
	if json.Unmarshal(v, &n) == nil {
		return n.String()
	}
	return ""
}

// jsonArgs accepts pm2's array form and the string form of older dumps.
func jsonArgs(v json.RawMessage) []string {
	var arr []string
	if json.Unmarshal(v, &arr) == nil {
		return arr
	}
	return strings.Fields(jsonString(v))
}

// loopbackPorts lists the TCP ports of proxy backends on this host.
func loopbackPorts(bs []Backend) []int {
	var ports []int
	for _, b := range bs {
		if b.Kind != "proxy" {
			continue
		}
		host, port, err := net.SplitHostPort(b.Addr)
		if err != nil {
			continue
		}
		if ip, err := netip.ParseAddr(host); host != "localhost" && (err != nil || !ip.IsLoopback()) {
			continue
		}
		if p, ok := parsePort(port); ok && !slices.Contains(ports, p) {
			ports = append(ports, p)
		}
	}
	return ports
}

// listeners maps ports in LISTEN state to the socket owner's uid, from
// /proc/net/tcp and tcp6:
//
//	sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode
//	0: 0100007F:0C1C 00000000:0000 0A ...  1001 ...
func (d *discoverer) listeners() map[int]int {
	m := map[int]int{}
	for _, f := range []string{"proc/net/tcp", "proc/net/tcp6"} {
		data, err := fs.ReadFile(d.fsys, f)
		if err != nil {
			continue
		}
		for line := range bytes.Lines(data) {
			fields := strings.Fields(string(line))
			if len(fields) < 8 || fields[3] != "0A" {
				continue
			}
			i := strings.LastIndexByte(fields[1], ':')
			if i < 0 {
				continue
			}
			port, err1 := strconv.ParseUint(fields[1][i+1:], 16, 16)
			uid, err2 := strconv.Atoi(fields[7])
			if err1 != nil || err2 != nil {
				continue
			}
			if _, dup := m[int(port)]; !dup {
				m[int(port)] = uid
			}
		}
	}
	return m
}

type passwdEntry struct {
	uid  int
	home string
}

// passwd lists local accounts with a real home. Read through the scanned
// root rather than os/user, so --root and tests see the right host.
func (d *discoverer) passwd() []passwdEntry {
	data, err := fs.ReadFile(d.fsys, "etc/passwd")
	if err != nil {
		return nil
	}
	var out []passwdEntry
	for line := range bytes.Lines(data) {
		f := strings.Split(strings.TrimRight(string(line), "\r\n"), ":")
		if len(f) < 7 || strings.HasPrefix(f[0], "#") {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		home := path.Clean(f[5])
		if err != nil || !path.IsAbs(home) || home == "/" || home == "/nonexistent" || home == "/dev/null" {
			continue
		}
		out = append(out, passwdEntry{uid: uid, home: home})
	}
	return out
}

func sortedKeys[V any](m map[int]V) []int {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
