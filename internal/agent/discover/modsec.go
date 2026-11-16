// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package discover

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/copanhq/copan/internal/agent/nginx"
)

// ModSecurity modes, weakest first.
const (
	WafOff           = "off"
	WafDetectionOnly = "detection_only"
	WafOn            = "on"
)

// ModSecurity is a site's WAF state.
type ModSecurity struct {
	Mode       string   `json:"mode"`                 // off | detection_only | on
	CRS        bool     `json:"crs,omitempty"`        // the OWASP Core Rule Set is included
	Exceptions []string `json:"exceptions,omitempty"` // "location /api/: off"
}

const (
	maxRulesDepth = 10
	maxRulesSize  = 4 << 20 // CRS's largest file is ~100 KiB
)

// rulesInfo is what matters in a ModSecurity rules file and its includes.
type rulesInfo struct {
	engine string // last SecRuleEngine, lowercased: on | off | detectiononly; "" = not set
	crs    bool
}

// serverModSec evaluates a server block: its mode, and its locations whose
// mode differs.
func (d *discoverer) serverModSec(srv nginx.Server) *ModSecurity {
	mode, crs := d.modSecMode(srv.ModSecurity)
	ms := &ModSecurity{Mode: mode, CRS: crs}
	for _, l := range srv.ModSecLocations {
		if lm, _ := d.modSecMode(l); lm != mode {
			ms.Exceptions = appendUnique(ms.Exceptions, fmt.Sprintf("location %s: %s", l.Location, lm))
		}
	}
	return ms
}

// modSecMode: connector off → off; otherwise the rule engine decides. Rules
// apply in order (inherited first), the last SecRuleEngine wins. Not set at
// all means enforcing: libmodsecurity v3 skips only Off and holds back only
// DetectionOnly.
func (d *discoverer) modSecMode(ms nginx.ModSecurity) (mode string, crs bool) {
	if !ms.On {
		return WafOff, false
	}
	engine := ""
	for _, r := range ms.Rules {
		var ri rulesInfo
		switch {
		case r.File != "":
			ri = d.rulesFile(d.abs(r.File), 0)
		case r.Inline != "":
			ri = d.rulesText(r.Inline, d.prefix, 0)
		case r.Remote != "":
			d.warn("modsecurity_rules_remote %s: remote rules are not read; a SecRuleEngine in them is not seen", r.Remote)
		}
		engine = cmpOr(ri.engine, engine)
		crs = crs || ri.crs
	}
	switch engine {
	case "off":
		return WafOff, false
	case "detectiononly":
		return WafDetectionOnly, crs
	}
	return WafOn, crs
}

func (d *discoverer) rulesFile(name string, depth int) rulesInfo {
	if ri, ok := d.rules[name]; ok {
		return ri
	}
	if slices.Contains(d.reading, name) {
		d.warn("modsecurity rules %s: Include cycle, skipped", name)
		return rulesInfo{}
	}
	if depth > maxRulesDepth {
		d.warn("modsecurity rules %s: Include nesting deeper than %d, skipped", name, maxRulesDepth)
		return rulesInfo{}
	}
	var ri rulesInfo
	data, err := d.readRules(name)
	if err != nil {
		d.warn("modsecurity rules %s: %s; SecRuleEngine there is not checked", name, describeErr(err))
	} else {
		d.reading = append(d.reading, name)
		ri = d.rulesText(string(data), path.Dir(name), depth)
		d.reading = d.reading[:len(d.reading)-1]
	}
	d.rules[name] = ri
	return ri
}

func (d *discoverer) readRules(name string) ([]byte, error) {
	fi, err := fs.Stat(d.fsys, toFS(name))
	switch {
	case err != nil:
		return nil, err
	case fi.IsDir():
		return nil, errors.New("is a directory")
	case fi.Size() > maxRulesSize:
		return nil, fmt.Errorf("%d bytes, larger than the %d limit", fi.Size(), maxRulesSize)
	}
	return fs.ReadFile(d.fsys, toFS(name))
}

// rulesText reads SecRuleEngine and Include directives. dir resolves
// relative Include paths, as libmodsecurity does: against the including file.
func (d *discoverer) rulesText(text, dir string, depth int) rulesInfo {
	var ri rulesInfo
	for _, line := range ruleLines(text) {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		arg := strings.Trim(f[1], `"'`)
		switch strings.ToLower(f[0]) {
		case "secruleengine":
			ri.engine = strings.ToLower(arg)
		case "include":
			p := arg
			if !path.IsAbs(p) {
				p = path.Join(dir, p)
			}
			for _, name := range d.globRules(p) {
				sub := d.rulesFile(name, depth+1)
				ri.engine = cmpOr(sub.engine, ri.engine)
				ri.crs = ri.crs || sub.crs || isCRS(name)
			}
		}
	}
	return ri
}

// ruleLines splits rules text into directives: backslash-newline continues
// a line (multi-line SecRule), # starts a comment line.
func ruleLines(text string) []string {
	var out []string
	var cur strings.Builder
	for l := range strings.Lines(text) {
		l = strings.TrimRight(l, "\r\n")
		if s, ok := strings.CutSuffix(l, `\`); ok {
			cur.WriteString(s)
			cur.WriteByte(' ')
			continue
		}
		cur.WriteString(l)
		if s := strings.TrimSpace(cur.String()); s != "" && !strings.HasPrefix(s, "#") {
			out = append(out, s)
		}
		cur.Reset()
	}
	if s := strings.TrimSpace(cur.String()); s != "" && !strings.HasPrefix(s, "#") {
		out = append(out, s)
	}
	return out
}

func (d *discoverer) globRules(p string) []string {
	if !strings.ContainsAny(p, "*?[") {
		return []string{p}
	}
	matches, err := fs.Glob(d.fsys, toFS(p))
	if err != nil {
		d.warn("modsecurity Include %s: %v", p, err)
		return nil
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if fi, err := fs.Stat(d.fsys, m); err == nil && !fi.IsDir() {
			out = append(out, "/"+m)
		}
	}
	return out
}

// isCRS recognizes the OWASP Core Rule Set by its file names and the paths
// distributions install it under.
func isCRS(name string) bool {
	base, lower := path.Base(name), strings.ToLower(name)
	return strings.HasPrefix(base, "crs-setup.conf") ||
		(strings.HasPrefix(base, "REQUEST-9") && strings.HasSuffix(base, ".conf")) ||
		strings.Contains(lower, "coreruleset") || strings.Contains(lower, "owasp-crs") || strings.Contains(lower, "modsecurity-crs")
}

// mergeModSec combines the server blocks of one site: the weakest mode wins.
func mergeModSec(a, b *ModSecurity) *ModSecurity {
	if a == nil {
		return b
	}
	rank := func(m string) int { return slices.Index([]string{WafOff, WafDetectionOnly, WafOn}, m) }
	out := &ModSecurity{Mode: a.Mode, CRS: a.CRS && b.CRS, Exceptions: appendUnique(slices.Clone(a.Exceptions), b.Exceptions...)}
	switch ra, rb := rank(a.Mode), rank(b.Mode); {
	case rb < ra:
		out.Mode, out.CRS = b.Mode, b.CRS
	case ra < rb:
		out.CRS = a.CRS
	}
	return out
}

func (d *discoverer) abs(p string) string {
	if path.IsAbs(p) {
		return path.Clean(p)
	}
	return path.Join(d.prefix, p)
}

func (d *discoverer) warn(format string, args ...any) {
	d.warnings = appendUnique(d.warnings, fmt.Sprintf(format, args...))
}

func describeErr(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "file not found"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	}
	return err.Error()
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
