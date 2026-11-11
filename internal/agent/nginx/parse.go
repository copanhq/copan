// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package nginx parses nginx configuration files into a directive tree.
// It reads only; it never runs nginx and never fails on a single broken
// included file (that becomes a Warning).
package nginx

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
)

const (
	maxIncludeDepth = 10
	maxNesting      = 64
	maxFileSize     = 4 << 20 // configs are tiny; anything bigger is not a config
)

// Directive is one nginx directive. Block is nil for "name args;" and non-nil
// (possibly empty) for "name args { ... }".
type Directive struct {
	Name  string       `json:"name"`
	Args  []string     `json:"args,omitempty"`
	Block []*Directive `json:"block,omitempty"`
	File  string       `json:"file"` // absolute path inside the scanned root
	Line  int          `json:"line"`
}

// IsBlock reports whether the directive has a { } body.
func (d *Directive) IsBlock() bool { return d.Block != nil }

// Warning is a non-fatal problem: a broken or missing included file, an
// include cycle, etc. Parsing continues after it.
type Warning struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Msg  string `json:"msg"`
}

func (w Warning) String() string { return fmt.Sprintf("%s:%d: %s", w.File, w.Line, w.Msg) }

// Parse reads entry (an absolute path such as "/etc/nginx/nginx.conf") from
// fsys and splices every include in place, the way nginx does: relative
// include paths resolve against the directory of entry, globs expand in
// lexical order and skip dotfiles, a glob with no matches is not an error.
//
// A missing or syntactically broken entry file is an error (it matches
// errors.Is(err, fs.ErrNotExist) / errors.As(err, **SyntaxError)). Problems in
// included files are returned as warnings and that file is skipped.
func Parse(fsys fs.FS, entry string) ([]*Directive, []Warning, error) {
	if !path.IsAbs(entry) {
		return nil, nil, fmt.Errorf("nginx: entry must be an absolute path, got %q", entry)
	}
	entry = path.Clean(entry)
	p := &parser{fsys: fsys, prefix: path.Dir(entry)}
	dirs, err := p.parseFile(entry, 0)
	if err != nil {
		return nil, p.warnings, err
	}
	return dirs, p.warnings, nil
}

type parser struct {
	fsys     fs.FS
	prefix   string   // nginx conf prefix, e.g. "/etc/nginx"
	stack    []string // files currently being parsed, for cycle detection
	warnings []Warning
}

func (p *parser) warn(file string, line int, format string, args ...any) {
	p.warnings = append(p.warnings, Warning{File: file, Line: line, Msg: fmt.Sprintf(format, args...)})
}

func (p *parser) parseFile(name string, depth int) ([]*Directive, error) {
	data, err := p.read(name)
	if err != nil {
		return nil, err
	}
	toks, err := lex(data)
	if err != nil {
		if se, ok := errors.AsType[*SyntaxError](err); ok {
			se.File = name
		}
		return nil, err
	}
	dirs, err := buildTree(toks, name)
	if err != nil {
		return nil, err
	}

	p.stack = append(p.stack, name)
	defer func() { p.stack = p.stack[:len(p.stack)-1] }()
	return p.expand(dirs, depth), nil
}

func (p *parser) read(name string) ([]byte, error) {
	fi, err := fs.Stat(p.fsys, toFS(name))
	if err != nil {
		return nil, fmt.Errorf("nginx: %w", err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("nginx: %s is a directory", name)
	}
	if fi.Size() > maxFileSize {
		return nil, fmt.Errorf("nginx: %s is %d bytes, larger than the %d limit", name, fi.Size(), maxFileSize)
	}
	data, err := fs.ReadFile(p.fsys, toFS(name))
	if err != nil {
		return nil, fmt.Errorf("nginx: %w", err)
	}
	return data, nil
}

// expand replaces include directives, at any depth, with the included files' directives.
func (p *parser) expand(dirs []*Directive, depth int) []*Directive {
	out := make([]*Directive, 0, len(dirs))
	for _, d := range dirs {
		if d.Name == "include" && !d.IsBlock() {
			out = append(out, p.include(d, depth)...)
			continue
		}
		if d.IsBlock() {
			d.Block = p.expand(d.Block, depth)
		}
		out = append(out, d)
	}
	return out
}

func (p *parser) include(d *Directive, depth int) []*Directive {
	if len(d.Args) != 1 {
		p.warn(d.File, d.Line, "include: expected 1 argument, got %d", len(d.Args))
		return nil
	}
	pattern := d.Args[0]
	if !path.IsAbs(pattern) {
		pattern = path.Join(p.prefix, pattern)
	}
	files, err := p.glob(pattern)
	if err != nil {
		p.warn(d.File, d.Line, "include %s: %v", d.Args[0], err)
		return nil
	}

	var out []*Directive
	for _, f := range files {
		switch {
		case slices.Contains(p.stack, f):
			p.warn(d.File, d.Line, "include %s: cycle (%s), skipped", d.Args[0], strings.Join(append(p.stack, f), " -> "))
			continue
		case depth+1 > maxIncludeDepth:
			p.warn(d.File, d.Line, "include %s: nesting deeper than %d, skipped", f, maxIncludeDepth)
			continue
		}
		sub, err := p.parseFile(f, depth+1)
		if err != nil {
			if se, ok := errors.AsType[*SyntaxError](err); ok {
				p.warn(se.File, se.Line, "%s; file skipped", se.Msg)
			} else {
				p.warn(d.File, d.Line, "include %s: %s", f, describe(err))
			}
			continue
		}
		out = append(out, sub...)
	}
	return out
}

// glob returns absolute paths. A plain path is returned as-is (a missing file
// is reported when it's read). A pattern with no matches returns nothing.
func (p *parser) glob(pattern string) ([]string, error) {
	if !strings.ContainsAny(pattern, "*?[") {
		return []string{pattern}, nil
	}
	matches, err := fs.Glob(p.fsys, toFS(pattern))
	if err != nil {
		return nil, err
	}
	// glob(3), which nginx uses, does not let wildcards match a leading dot:
	// keeps vim swap files (.site.conf.swp) and the like out.
	dotOK := strings.HasPrefix(path.Base(pattern), ".")
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if !dotOK && strings.HasPrefix(path.Base(m), ".") {
			continue
		}
		if fi, err := fs.Stat(p.fsys, m); err == nil && fi.IsDir() {
			continue
		}
		out = append(out, "/"+m)
	}
	return out, nil
}

// toFS converts an absolute path to an fs.FS name: "/etc/nginx" → "etc/nginx".
func toFS(name string) string {
	name = strings.TrimPrefix(path.Clean(name), "/")
	if name == "" {
		return "."
	}
	return name
}

func describe(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "file not found"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	}
	return strings.TrimPrefix(err.Error(), "nginx: ")
}

// buildTree turns a token stream into directives.
func buildTree(toks []token, file string) ([]*Directive, error) {
	t := &treeBuilder{toks: toks, file: file}
	return t.block(0)
}

type treeBuilder struct {
	toks []token
	pos  int
	file string
}

func (t *treeBuilder) errf(line int, format string, args ...any) error {
	return &SyntaxError{File: t.file, Line: line, Msg: fmt.Sprintf(format, args...)}
}

func (t *treeBuilder) lastLine() int {
	if len(t.toks) == 0 {
		return 1
	}
	return t.toks[len(t.toks)-1].line
}

// block reads directives until the matching '}' (nesting > 0) or end of input (nesting == 0).
func (t *treeBuilder) block(nesting int) ([]*Directive, error) {
	if nesting > maxNesting {
		return nil, t.errf(t.toks[t.pos-1].line, "blocks nested deeper than %d", maxNesting)
	}
	out := []*Directive{}
	for {
		if t.pos >= len(t.toks) {
			if nesting > 0 {
				return nil, t.errf(t.lastLine(), `unexpected end of file, expecting "}"`)
			}
			return out, nil
		}
		tok := t.toks[t.pos]
		t.pos++
		switch tok.kind {
		case tokRBrace:
			if nesting == 0 {
				return nil, t.errf(tok.line, `unexpected "}"`)
			}
			return out, nil
		case tokLBrace, tokSemicolon:
			return nil, t.errf(tok.line, "unexpected %q", tok.val)
		}

		d := &Directive{Name: tok.val, File: t.file, Line: tok.line}
		if err := t.directiveRest(d, nesting); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
}

// directiveRest reads arguments and the terminating ';' or '{ ... }'.
func (t *treeBuilder) directiveRest(d *Directive, nesting int) error {
	for t.pos < len(t.toks) {
		tok := t.toks[t.pos]
		t.pos++
		switch tok.kind {
		case tokWord:
			d.Args = append(d.Args, tok.val)
		case tokSemicolon:
			return nil
		case tokLBrace:
			block, err := t.block(nesting + 1)
			if err != nil {
				return err
			}
			d.Block = block // non-nil even when empty
			return nil
		case tokRBrace:
			return t.errf(tok.line, `unexpected "}", expecting ";" after %q`, d.Name)
		}
	}
	return t.errf(d.Line, `unexpected end of file, expecting ";" or "{" after %q`, d.Name)
}
