// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// logQuery is a parsed nginx log search, in the shape SearchNginxLogs takes.
//
// Syntax: words and "quoted phrases" match anywhere in the line (case
// insensitive), -word excludes; key:value filters, comma-separated values
// are alternatives, the same key twice too:
//
//	status:500  status:5xx  status:400-499  status:404,5xx
//	host:shop.example.com  host:*.example.com     (the vhost: server block's first name)
//	method:POST            ip:203.0.113.7  ip:10.0.0.0/8
//	path:/api              (prefix; path:*checkout* anywhere; the query string is part of it)
//	level:warn             (error log lines at warn or more severe)
//	kind:access  kind:error
//	file:shop.access.log   (end of the path; file:/var/log/nginx/x.log exactly)
//	rt:>500  rt:>=1s  rt:<100ms  rt:200..800   ($request_time, ms by default)
//
// An unknown key is a word ("http://x" searches for the URL).
type logQuery struct {
	Kind         string
	VHosts       []string // LIKE patterns
	Statuses     []int32
	Methods      []string
	Nets         []string // prefixes, "10.0.0.0/8"
	URIs, Files  []string // LIKE patterns
	Levels       []string
	MinMS, MaxMS *float32
	Terms, Excl  []string // ILIKE patterns
}

const maxQueryTerms = 32

// errorLevels is nginx's error_log levels, least severe first.
var errorLevels = []string{"debug", "info", "notice", "warn", "error", "crit", "alert", "emerg"}

func parseLogQuery(s string) (logQuery, error) {
	q := logQuery{Statuses: []int32{}, VHosts: []string{}, Methods: []string{}, Nets: []string{}, URIs: []string{},
		Files: []string{}, Levels: []string{}, Terms: []string{}, Excl: []string{}}
	toks, err := tokenize(s)
	if err != nil {
		return q, err
	}
	if len(toks) > maxQueryTerms {
		return q, fmt.Errorf("too many terms (%d, at most %d)", len(toks), maxQueryTerms)
	}
	for _, t := range toks {
		key, val, isKV := "", t.text, false
		if !t.quoted {
			if k, v, ok := strings.Cut(t.text, ":"); ok && v != "" && filterKeys[strings.ToLower(k)] {
				key, val, isKV = strings.ToLower(k), v, true
			}
		}
		if !isKV {
			if t.neg {
				q.Excl = append(q.Excl, "%"+likeEscape(t.text)+"%")
			} else {
				q.Terms = append(q.Terms, "%"+likeEscape(t.text)+"%")
			}
			continue
		}
		if t.neg {
			return q, fmt.Errorf("-%s: only words can be excluded, not filters", t.text)
		}
		for _, v := range strings.Split(val, ",") {
			if v == "" {
				continue
			}
			if err := q.add(key, v); err != nil {
				return q, err
			}
		}
	}
	slices.Sort(q.Statuses)
	q.Statuses = slices.Compact(q.Statuses)
	slices.Sort(q.Levels)
	q.Levels = slices.Compact(q.Levels)
	return q, nil
}

var filterKeys = map[string]bool{
	"status": true, "host": true, "vhost": true, "method": true, "ip": true, "path": true, "uri": true,
	"level": true, "kind": true, "type": true, "file": true, "rt": true, "duration": true,
}

func (q *logQuery) add(key, v string) error {
	switch key {
	case "status":
		lo, hi, err := statusRange(v)
		if err != nil {
			return err
		}
		if len(q.Statuses)+int(hi-lo+1) > 1000 {
			return fmt.Errorf("status:%s: too many statuses", v)
		}
		for s := lo; s <= hi; s++ {
			q.Statuses = append(q.Statuses, s)
		}
	case "host", "vhost":
		q.VHosts = append(q.VHosts, globPattern(strings.ToLower(v), false))
	case "method":
		q.Methods = append(q.Methods, strings.ToUpper(v))
	case "ip":
		p, err := ipFilter(v)
		if err != nil {
			return err
		}
		q.Nets = append(q.Nets, p)
	case "path", "uri":
		q.URIs = append(q.URIs, globPattern(v, true))
	case "file":
		p := globPattern(v, false)
		if !strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "*") {
			p = "%" + p
		}
		q.Files = append(q.Files, p)
	case "level":
		i := slices.Index(errorLevels, strings.ToLower(v))
		if i < 0 {
			return fmt.Errorf("level:%s: one of %s", v, strings.Join(errorLevels, ", "))
		}
		q.Levels = append(q.Levels, errorLevels[i:]...)
	case "kind", "type":
		v = strings.ToLower(v)
		if v != "access" && v != "error" {
			return fmt.Errorf("%s:%s: access or error", key, v)
		}
		if q.Kind != "" && q.Kind != v {
			return fmt.Errorf("kind: access or error, not both")
		}
		q.Kind = v
	case "rt", "duration":
		return q.duration(v)
	}
	return nil
}

// ipFilter reads ip:203.0.113.7 or ip:10.0.0.0/8 into a prefix for inet <<=.
func ipFilter(v string) (string, error) {
	p, err := netip.ParsePrefix(v)
	if err != nil {
		a, aerr := netip.ParseAddr(v)
		if aerr != nil {
			return "", fmt.Errorf("ip:%s: not an address or a CIDR prefix", v)
		}
		a = a.WithZone("").Unmap()
		p = netip.PrefixFrom(a, a.BitLen())
	}
	return p.Masked().String(), nil
}

// statusRange reads 404, 5xx, 400-499.
func statusRange(v string) (int32, int32, error) {
	bad := fmt.Errorf("status:%s: a status (404), a class (5xx) or a range (400-499)", v)
	if len(v) == 3 && strings.EqualFold(v[1:], "xx") && v[0] >= '1' && v[0] <= '9' {
		lo := int32(v[0]-'0') * 100
		return lo, lo + 99, nil
	}
	a, b, isRange := strings.Cut(v, "-")
	lo, err := strconv.Atoi(a)
	if err != nil {
		return 0, 0, bad
	}
	hi := lo
	if isRange {
		if hi, err = strconv.Atoi(b); err != nil {
			return 0, 0, bad
		}
	}
	if lo < 100 || hi > 999 || lo > hi {
		return 0, 0, bad
	}
	return int32(lo), int32(hi), nil
}

// duration reads >500, >=1s, <100ms, <=2s, 200..800 into MinMS/MaxMS.
func (q *logQuery) duration(v string) error {
	bad := fmt.Errorf("rt:%s: like >500, >=1s, <100ms or 200..800 (ms unless s or m)", v)
	set := func(p **float32, s string) error {
		ms, ok := parseMS(s)
		if !ok {
			return bad
		}
		*p = &ms
		return nil
	}
	switch {
	case strings.Contains(v, ".."):
		a, b, _ := strings.Cut(v, "..")
		if err := set(&q.MinMS, a); err != nil {
			return err
		}
		return set(&q.MaxMS, b)
	case strings.HasPrefix(v, ">="):
		return set(&q.MinMS, v[2:])
	case strings.HasPrefix(v, ">"):
		return set(&q.MinMS, v[1:])
	case strings.HasPrefix(v, "<="):
		return set(&q.MaxMS, v[2:])
	case strings.HasPrefix(v, "<"):
		return set(&q.MaxMS, v[1:])
	}
	return bad
}

func parseMS(s string) (float32, bool) {
	mult := 1.0
	switch {
	case strings.HasSuffix(s, "ms"):
		s = s[:len(s)-2]
	case strings.HasSuffix(s, "s"):
		s, mult = s[:len(s)-1], 1000
	case strings.HasSuffix(s, "m"):
		s, mult = s[:len(s)-1], 60000
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f < 0 {
		return 0, false
	}
	return float32(f * mult), true
}

// likeEscape makes s match itself in a LIKE/ILIKE pattern (escape '\').
func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// globPattern turns a value with * wildcards into a LIKE pattern; prefix
// adds a trailing wildcard to one without any.
func globPattern(v string, prefix bool) string {
	p := strings.ReplaceAll(likeEscape(v), "*", "%")
	if prefix && !strings.Contains(v, "*") {
		p += "%"
	}
	return p
}

type token struct {
	text   string
	quoted bool // started with a quote: never a key:value
	neg    bool
}

// tokenize splits on spaces outside double quotes; quotes are removed, \"
// inside them is a quote.
func tokenize(s string) ([]token, error) {
	var out []token
	rs := []rune(s)
	for i := 0; i < len(rs); {
		if unicode.IsSpace(rs[i]) {
			i++
			continue
		}
		var t token
		if rs[i] == '-' && i+1 < len(rs) && !unicode.IsSpace(rs[i+1]) {
			t.neg = true
			i++
		}
		t.quoted = rs[i] == '"'
		var b strings.Builder
		inQ := false
		for ; i < len(rs) && (inQ || !unicode.IsSpace(rs[i])); i++ {
			switch {
			case rs[i] == '\\' && inQ && i+1 < len(rs) && rs[i+1] == '"':
				b.WriteRune('"')
				i++
			case rs[i] == '"':
				inQ = !inQ
			default:
				b.WriteRune(rs[i])
			}
		}
		if inQ {
			return nil, fmt.Errorf("unclosed quote")
		}
		if t.text = b.String(); t.text != "" {
			out = append(out, t)
		}
	}
	return out, nil
}
