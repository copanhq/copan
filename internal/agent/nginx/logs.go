// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package nginx

import (
	"path"
	"strings"
)

// Defaults of the distribution packages (Debian, Ubuntu, RHEL, nginx.org):
// --http-log-path and --error-log-path.
const (
	DefaultAccessLog = "/var/log/nginx/access.log"
	DefaultErrorLog  = "/var/log/nginx/error.log"
)

// LogFormat is a log_format definition. Format is the concatenation of the
// directive's string arguments, variables unexpanded.
type LogFormat struct {
	Name   string `json:"name"`
	Escape string `json:"escape,omitempty"` // "" (default), "json" or "none"
	Format string `json:"format"`
}

// Combined is nginx's predefined format, used when access_log names none.
var Combined = LogFormat{
	Name:   "combined",
	Format: `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`,
}

// AccessLog is a file an http server block writes requests to.
type AccessLog struct {
	Path   string    `json:"path"`
	Format LogFormat `json:"format"`
}

// ErrorLog is a file an http server block writes errors to.
type ErrorLog struct {
	Path  string `json:"path"`
	Level string `json:"level"` // minimum level nginx writes; "error" by default
}

// logLevels is what nginx accepts as the error_log level, least severe first.
var logLevels = []string{"debug", "info", "notice", "warn", "error", "crit", "alert", "emerg"}

// logs is the log configuration at one level (main, http, server). A nil
// slice means "not set here, inherit"; an empty one means "off".
type logs struct {
	access []AccessLog
	errors []ErrorLog
}

// inherit fills what child doesn't set from parent, the way nginx merges
// access_log and error_log: a level that has the directive replaces the
// inherited list entirely.
func (child logs) inherit(parent logs) logs {
	if child.access == nil {
		child.access = parent.access
	}
	if child.errors == nil {
		child.errors = parent.errors
	}
	return child
}

// logFormats reads the http-level log_format directives. nginx allows them
// in http only.
func (e *extractor) logFormats(block []*Directive) {
	for _, d := range block {
		if d.Name != "log_format" {
			continue
		}
		if len(d.Args) < 2 {
			e.warn(d, "log_format: expected a name and a format")
			continue
		}
		f := LogFormat{Name: d.Args[0]}
		args := d.Args[1:]
		if esc, ok := strings.CutPrefix(args[0], "escape="); ok {
			f.Escape, args = esc, args[1:]
			if esc == "default" {
				f.Escape = ""
			}
		}
		if f.Name == "combined" {
			e.warn(d, "log_format combined: the name is predefined; nginx rejects redefining it")
			continue
		}
		f.Format = strings.Join(args, "")
		e.cfg.LogFormats[f.Name] = f
	}
}

// levelLogs reads the access_log and error_log directives of one block.
func (e *extractor) levelLogs(block []*Directive) logs {
	var l logs
	off := false
	for _, d := range block {
		switch d.Name {
		case "access_log":
			if l.access == nil {
				l.access = []AccessLog{}
			}
			if len(d.Args) > 0 && d.Args[0] == "off" {
				off = true // cancels every access_log on this level
				continue
			}
			if a, ok := e.accessLog(d); ok {
				l.access = append(l.access, a)
			}
		case "error_log":
			if l.errors == nil {
				l.errors = []ErrorLog{}
			}
			if el, ok := e.errorLog(d); ok {
				l.errors = append(l.errors, el)
			}
		}
	}
	if off {
		l.access = []AccessLog{}
	}
	return l
}

// accessLog parses "access_log path [format [buffer=] [gzip] [flush=] [if=]]"
// and "access_log off". Only plain files can be tailed.
func (e *extractor) accessLog(d *Directive) (AccessLog, bool) {
	if len(d.Args) == 0 {
		e.warn(d, "access_log: missing argument")
		return AccessLog{}, false
	}
	p := d.Args[0]
	if !e.logPath(d, "access_log", p) {
		return AccessLog{}, false
	}
	a := AccessLog{Path: path.Clean(p), Format: Combined}
	for i, arg := range d.Args[1:] {
		switch {
		case i == 0 && !strings.Contains(arg, "="):
			if arg == "combined" {
				break
			}
			f, ok := e.cfg.LogFormats[arg]
			if !ok {
				e.warn(d, "access_log %s: unknown log_format %q, skipped", p, arg)
				return AccessLog{}, false
			}
			a.Format = f
		case arg == "gzip" || strings.HasPrefix(arg, "gzip="):
			e.warn(d, "access_log %s is gzip-compressed and can't be tailed, skipped", p)
			return AccessLog{}, false
		}
	}
	return a, true
}

// errorLog parses "error_log file [level]".
func (e *extractor) errorLog(d *Directive) (ErrorLog, bool) {
	if len(d.Args) == 0 {
		e.warn(d, "error_log: missing argument")
		return ErrorLog{}, false
	}
	p, level := d.Args[0], "error"
	if len(d.Args) > 1 {
		level = d.Args[1]
		if !isLogLevel(level) {
			e.warn(d, "error_log %s: unknown level %q", p, level)
			level = "error"
		}
	}
	// "error_log stderr" and "/dev/null" (a common way to silence it) aren't files.
	if p == "stderr" || p == "/dev/null" || !e.logPath(d, "error_log", p) {
		return ErrorLog{}, false
	}
	return ErrorLog{Path: path.Clean(p), Level: level}, true
}

// logPath reports whether p is a file the agent can tail, warning when not.
func (e *extractor) logPath(d *Directive, name, p string) bool {
	switch {
	case strings.HasPrefix(p, "syslog:"), strings.HasPrefix(p, "memory:"):
		return false // not a file; nothing to warn about, it's a choice
	case p == "/dev/stdout", p == "/dev/stderr":
		return false
	case strings.Contains(p, "$"):
		e.warn(d, "%s %s uses a variable, skipped", name, p)
		return false
	case !path.IsAbs(p):
		e.warn(d, "%s %s is relative to the nginx prefix, which the agent doesn't know; use an absolute path", name, p)
		return false
	}
	return true
}

func isLogLevel(s string) bool {
	for _, l := range logLevels {
		if l == s {
			return true
		}
	}
	return false
}

// LogLevelAtLeast reports whether level is min or more severe. Unknown
// levels are never.
func LogLevelAtLeast(level, min string) bool {
	li, mi := -1, -1
	for i, l := range logLevels {
		if l == level {
			li = i
		}
		if l == min {
			mi = i
		}
	}
	return li >= 0 && mi >= 0 && li >= mi
}

// locationLogs records the files a location or if block logs to itself.
// "access_log off" there writes nothing, which needs no record.
func (e *extractor) locationLogs(s *Server, block []*Directive) {
	l := e.levelLogs(block)
	s.LocationAccessLogs = append(s.LocationAccessLogs, l.access...)
	s.LocationErrorLogs = append(s.LocationErrorLogs, l.errors...)
}

// serverLogs resolves a server block's logs: its own directives, else the
// http level's, else nginx's compiled-in defaults.
func serverLogs(own, inherited logs) ([]AccessLog, []ErrorLog) {
	l := own.inherit(inherited)
	if l.access == nil {
		l.access = []AccessLog{{Path: DefaultAccessLog, Format: Combined}}
	}
	if l.errors == nil {
		l.errors = []ErrorLog{{Path: DefaultErrorLog, Level: "error"}}
	}
	return l.access, l.errors
}
