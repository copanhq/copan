// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package nginxlog

import (
	"errors"
	"fmt"
	"io/fs"
	"os/user"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/copanhq/copan/internal/agent/discover"
	"github.com/copanhq/copan/internal/agent/nginx"
)

const (
	kindAccess = "access"
	kindError  = "error"
)

// target is one log file and the virtual hosts (server blocks) writing to it.
type target struct {
	path    string
	kind    string
	format  *Format // access logs
	fmtName string
	vhosts  []string // vhostOf each server block writing to it, unique
	names   *nameIndex
}

// vhost is what a line of t counts under: the server block whose
// server_name matches the line's Host (or the error context's server/host),
// else the only block writing t, else "" (shared file, no host in the line;
// or the main-level error log).
func (t *target) vhost(hosts ...string) string {
	for _, h := range hosts {
		if v := t.names.match(h); v != "" {
			return v
		}
	}
	if len(t.vhosts) == 1 {
		return t.vhosts[0]
	}
	return ""
}

// vhostOf names a server block: its first literal server_name, "_" for a
// catch-all block without one. Bounded by the config, unlike Host headers.
func vhostOf(s nginx.Server) string {
	for _, n := range s.Names {
		if n != "" && n != "_" && !strings.HasPrefix(n, "~") && !strings.Contains(n, "*") && !strings.HasPrefix(n, ".") {
			return strings.ToLower(n)
		}
	}
	return "_"
}

// targets lists every file the configuration logs to: each server block's
// access and error logs (its own, inherited or nginx's defaults), the ones
// its locations set, and the main level's error log. Warnings are for the
// host.
func targets(cfg nginx.Config) ([]*target, []string) {
	var out []*target
	var warns []string
	by := map[string]*target{}
	add := func(kind, p string, f *nginx.LogFormat, srv *nginx.Server) {
		key := kind + ":" + p
		t, ok := by[key]
		if !ok {
			t = &target{path: p, kind: kind, names: &nameIndex{exact: map[string]string{}}}
			if f != nil {
				t.format, t.fmtName = Compile(*f), f.Name
			}
			by[key] = t
			out = append(out, t)
		} else if f != nil && f.Name != t.fmtName {
			w := fmt.Sprintf("access log %s is written with formats %s and %s; parsing it as %s", p, t.fmtName, f.Name, t.fmtName)
			if !slices.Contains(warns, w) {
				warns = append(warns, w)
			}
		}
		if srv == nil {
			return
		}
		v := vhostOf(*srv)
		if !slices.Contains(t.vhosts, v) {
			t.vhosts = append(t.vhosts, v)
		}
		t.names.add(srv.Names, v)
	}
	for i := range cfg.Servers {
		s := &cfg.Servers[i]
		for _, a := range slices.Concat(s.AccessLogs, s.LocationAccessLogs) {
			add(kindAccess, a.Path, &a.Format, s)
		}
		for _, e := range slices.Concat(s.ErrorLogs, s.LocationErrorLogs) {
			add(kindError, e.Path, nil, s)
		}
	}
	for _, e := range cfg.ErrorLogs {
		add(kindError, e.Path, nil, nil)
	}
	return out, warns
}

// nameIndex matches a Host against server_names the way nginx picks a
// server block: exact, then wildcards (*.x, .x, x.*), then regexes, in
// config order within each kind.
type nameIndex struct {
	exact map[string]string
	wild  []struct{ suffix, prefix, vhost string }
	res   []struct {
		re    *regexp.Regexp
		vhost string
	}
}

func (x *nameIndex) add(names []string, vhost string) {
	for _, n := range names {
		n = strings.ToLower(n)
		switch {
		case n == "" || n == "_":
		case strings.HasPrefix(n, "~"):
			if re, err := regexp.Compile(n[1:]); err == nil {
				x.res = append(x.res, struct {
					re    *regexp.Regexp
					vhost string
				}{re, vhost})
			}
		case strings.HasPrefix(n, "*."):
			x.wild = append(x.wild, struct{ suffix, prefix, vhost string }{suffix: n[1:], vhost: vhost})
		case strings.HasPrefix(n, "."): // .x: x and *.x
			if _, ok := x.exact[n[1:]]; !ok {
				x.exact[n[1:]] = vhost
			}
			x.wild = append(x.wild, struct{ suffix, prefix, vhost string }{suffix: n, vhost: vhost})
		case strings.HasSuffix(n, ".*"):
			x.wild = append(x.wild, struct{ suffix, prefix, vhost string }{prefix: n[:len(n)-1], vhost: vhost})
		default:
			if _, ok := x.exact[n]; !ok {
				x.exact[n] = vhost
			}
		}
	}
}

func (x *nameIndex) match(host string) string {
	host = normHost(host)
	if host == "" {
		return ""
	}
	if v, ok := x.exact[host]; ok {
		return v
	}
	for _, w := range x.wild {
		if (w.suffix != "" && strings.HasSuffix(host, w.suffix)) || (w.prefix != "" && strings.HasPrefix(host, w.prefix)) {
			return w.vhost
		}
	}
	for _, r := range x.res {
		if r.re.MatchString(host) {
			return r.vhost
		}
	}
	return ""
}

// Annotate adds what stops the agent from reading the nginx logs: a site's
// unreadable files to the site's warnings (shown on the site page), the
// other unreadable files and format clashes to the host's. Inventory calls it.
func Annotate(fsys fs.FS, res *discover.Result) {
	ts, warns := targets(res.Nginx)
	hint := map[string]string{}
	for _, t := range ts {
		if _, done := hint[t.path]; !done {
			hint[t.path] = readHint(fsys, t.path)
		}
	}
	ofSites := map[string]bool{}
	for i := range res.Sites {
		s := &res.Sites[i]
		var paths []string
		for _, a := range s.AccessLogs {
			paths = append(paths, a.Path)
		}
		for _, e := range s.ErrorLogs {
			paths = append(paths, e.Path)
		}
		for _, p := range paths {
			ofSites[p] = true
			h, ok := hint[p]
			if !ok {
				h = readHint(fsys, p)
			}
			if h != "" && !slices.Contains(s.Warnings, h) {
				s.Warnings = append(s.Warnings, h)
			}
		}
	}
	for _, t := range ts {
		if h := hint[t.path]; h != "" && !ofSites[t.path] && !slices.Contains(warns, h) {
			warns = append(warns, h)
		}
	}
	res.Warnings = append(res.Warnings, warns...)
}

// readHint is "" when the agent can read p (or p doesn't exist yet: nginx
// creates it with the first request), else what to do about it.
func readHint(fsys fs.FS, p string) string {
	f, err := fsys.Open(fsName(p))
	if err == nil {
		f.Close()
		return ""
	}
	if !errors.Is(err, fs.ErrPermission) {
		return ""
	}
	fi, serr := fs.Stat(fsys, fsName(p))
	if serr != nil {
		// The directory can't be entered (/var/log/nginx is often 0750 root:adm).
		return fmt.Sprintf("nginx log %s is not readable by the agent (permission denied on its directory); on Debian/Ubuntu run install.sh again (it adds the agent to adm), otherwise add the group that owns it with install.sh --groups", p)
	}
	group := ""
	if gid, ok := fileGID(fi); ok {
		if g, err := user.LookupGroupId(strconv.FormatUint(uint64(gid), 10)); err == nil {
			group = g.Name
		}
	}
	mode := fi.Mode().Perm()
	if group == "adm" && mode&0o040 != 0 {
		return fmt.Sprintf("nginx log %s is not readable by the agent (group adm, mode %#o); run install.sh again: installs before adm was added automatically lack it", p, mode)
	}
	if group != "" && mode&0o040 != 0 {
		return fmt.Sprintf("nginx log %s is not readable by the agent (group %s, mode %#o); run install.sh again with --groups %s, listing any groups it already has too", p, group, mode, group)
	}
	who := "its group"
	if group != "" {
		who = "group " + group
	}
	return fmt.Sprintf("nginx log %s is not readable by the agent (%s, mode %#o, no group read); make logrotate create it group-readable (create 0640 www-data adm); install.sh gives the agent adm", p, who, mode)
}

// normHost strips a port from a Host header value.
func normHost(h string) string {
	h = strings.ToLower(h)
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.HasSuffix(h, "]") {
		h = h[:i]
	}
	return h
}
