// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package host

import (
	"context"
	"errors"
	"io/fs"
	"os/exec"
	"path"
	"regexp"
	"strings"

	"github.com/copanhq/copan/internal/agent/nginx"
)

const nginxConf = "/etc/nginx/nginx.conf"

// Nginx is the web server build. Per-site ModSecurity state is inventory
// (package discover); this only says whether the connector is loaded.
type Nginx struct {
	Product     string     `json:"product,omitempty"` // nginx | openresty | angie; "" when the binary could not be run
	Version     string     `json:"version,omitempty"` // 1.24.0
	ModSecurity bool       `json:"modsecurity"`       // ModSecurity-nginx connector loaded
	TLS         TLSLibrary `json:"tls,omitzero"`      // "built with" line; zero: built without SSL
}

// nginxBinaries are tried in order. The agent's PATH is /usr/sbin:/usr/bin:/sbin:/bin.
var nginxBinaries = []string{"nginx", "openresty", "angie", "/usr/local/nginx/sbin/nginx"}

// "nginx version: nginx/1.24.0 (Ubuntu)", "nginx version: openresty/1.25.3.1", "Angie version: Angie/1.8.0".
var nginxVersionRe = regexp.MustCompile(`(?m)^\S+ version: ([A-Za-z]+)/(\S+)`)

// readNginx reads load_module from the config (also under scan --root) and,
// live, asks the binary for its version and compiled-in modules. `nginx -V`
// only prints: it reads no config and needs no privileges.
func (c *Collector) readNginx(ctx context.Context, h *Host) {
	var n Nginx
	found := false

	dirs, _, err := nginx.Parse(c.fsys, nginxConf) // parse warnings are reported by discovery
	switch {
	case err == nil:
		found = true
		n.ModSecurity = loadsModSecurity(dirs)
	case !errors.Is(err, fs.ErrNotExist):
		found = true
		h.warn("nginx config: %v", err)
	}

	if c.live {
		out, err := c.nginxV(ctx)
		switch {
		case err == nil:
			found = true
			n.Product, n.Version = parseNginxVersion(out)
			n.ModSecurity = n.ModSecurity || staticModSecurity(out)
			n.TLS, _ = parseNginxTLS(out)
			if n.Version == "" {
				h.warn("nginx -V: unrecognized output %q", firstLine(out))
			}
		case !notInstalled(err):
			h.warn("nginx -V: %v", err)
		case found:
			h.warn("nginx config found, but no nginx binary in PATH; version unknown")
		}
	}

	if found {
		h.Nginx = &n
	}
}

// nginxV runs the first nginx binary found. -V writes to stderr.
func (c *Collector) nginxV(ctx context.Context) ([]byte, error) {
	err := error(exec.ErrNotFound)
	for _, bin := range nginxBinaries {
		var out []byte
		if out, err = c.runAll(ctx, bin, "-V"); !notInstalled(err) {
			return out, err
		}
	}
	return nil, err
}

// notInstalled: not in PATH, or (for an absolute path) no such file.
func notInstalled(err error) bool {
	return errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist)
}

func parseNginxVersion(out []byte) (product, version string) {
	m := nginxVersionRe.FindSubmatch(out)
	if m == nil {
		return "", ""
	}
	return strings.ToLower(string(m[1])), string(m[2])
}

// staticModSecurity: built with --add-module=.../ModSecurity-nginx. A
// --add-dynamic-module build still needs load_module, so it doesn't count.
func staticModSecurity(out []byte) bool {
	for _, line := range strings.Split(string(out), "\n") {
		args, ok := strings.CutPrefix(strings.TrimSpace(line), "configure arguments:")
		if !ok {
			continue
		}
		for _, f := range strings.Fields(args) {
			if mod, ok := strings.CutPrefix(f, "--add-module="); ok && strings.Contains(strings.ToLower(mod), "modsecurity") {
				return true
			}
		}
	}
	return false
}

// loadsModSecurity looks for load_module in the main context, where nginx
// allows it (Debian: modules-enabled/50-mod-http-modsecurity.conf).
func loadsModSecurity(dirs []*nginx.Directive) bool {
	for _, d := range dirs {
		if d.Name == "load_module" && len(d.Args) == 1 && path.Base(d.Args[0]) == "ngx_http_modsecurity_module.so" {
			return true
		}
	}
	return false
}

func firstLine(b []byte) string {
	line, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return line
}
