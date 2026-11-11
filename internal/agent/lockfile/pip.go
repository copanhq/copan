// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package lockfile

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
)

// A pinned requirement: name, optional [extras], "==", version, optional "; marker".
var pinnedRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([^\s;\\#]+)`)

var pypiNameRe = regexp.MustCompile(`[-_.]+`)

// parseRequirements reads a pinned requirements.txt.
//
// Direct dependencies: pip-compile output marks every line with "# via";
// a line whose via-block mentions "-r <file>" came from requirements.in.
// Without any "# via" comments (hand-written or `pip freeze`), every line is
// treated as direct: there is nothing better to go on.
func parseRequirements(_ fs.FS, _ string, data []byte) ([]Package, []string, error) {
	type req struct {
		pkg Package
		via []string
	}
	var reqs []*req
	var warns []string
	compiled := false

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var cur *req
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := sc.Text()
		line := strings.TrimSpace(raw)

		if c, ok := strings.CutPrefix(line, "#"); ok {
			c = strings.TrimSpace(c)
			if cur != nil && (c == "via" || strings.HasPrefix(c, "via ")) {
				compiled = true
				cur.via = append(cur.via, strings.TrimSpace(c[len("via"):]))
			} else if cur != nil && (strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t")) && len(cur.via) > 0 {
				cur.via = append(cur.via, c) // continuation of a multi-line "# via" block
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "--hash") || strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t") {
			continue // blank, or a continuation line (hashes) of the previous requirement
		}
		cur = nil
		switch {
		case strings.HasPrefix(line, "-r ") || strings.HasPrefix(line, "-c ") ||
			strings.HasPrefix(line, "--requirement") || strings.HasPrefix(line, "--constraint"):
			warns = append(warns, fmt.Sprintf("line %d: %s not followed", lineNo, strings.Fields(line)[0]))
			continue
		case strings.HasPrefix(line, "-e ") || strings.HasPrefix(line, "--editable"):
			warns = append(warns, fmt.Sprintf("line %d: editable/VCS/URL requirement skipped: %s", lineNo, trimLine(line)))
			continue
		case strings.HasPrefix(line, "-"):
			continue // --index-url, --extra-index-url, --find-links, ... (before the URL check: they contain "://")
		case strings.Contains(line, "://") || strings.Contains(line, " @ "):
			warns = append(warns, fmt.Sprintf("line %d: editable/VCS/URL requirement skipped: %s", lineNo, trimLine(line)))
			continue
		}

		m := pinnedRe.FindStringSubmatch(line)
		if m == nil {
			warns = append(warns, fmt.Sprintf("line %d: not pinned with ==, skipped: %s", lineNo, trimLine(line)))
			continue
		}
		name := pypiName(m[1])
		cur = &req{pkg: Package{Ecosystem: PyPI, Name: name, Version: m[2], PURL: PURL(PyPI, name, m[2])}}
		reqs = append(reqs, cur)
	}
	if err := sc.Err(); err != nil {
		return nil, warns, err
	}

	pkgs := make([]Package, 0, len(reqs))
	for _, r := range reqs {
		r.pkg.Direct = !compiled
		for _, v := range r.via {
			if strings.HasPrefix(v, "-r ") {
				r.pkg.Direct = true
			}
		}
		pkgs = append(pkgs, r.pkg)
	}
	return pkgs, warns, nil
}

// pypiName normalizes per PEP 503: lowercase, runs of -_. become "-".
func pypiName(n string) string { return pypiNameRe.ReplaceAllString(strings.ToLower(n), "-") }

func trimLine(s string) string {
	s = strings.TrimSpace(strings.TrimSuffix(s, "\\"))
	if len(s) > 80 {
		return s[:77] + "..."
	}
	return s
}
