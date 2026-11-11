// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package nginx

import (
	"bytes"
	"fmt"
	"strings"
)

type tokenKind int

const (
	tokWord      tokenKind = iota // bare or quoted word, quotes stripped, escapes resolved
	tokLBrace                     // {
	tokRBrace                     // }
	tokSemicolon                  // ;
)

type token struct {
	kind tokenKind
	val  string
	line int
}

// SyntaxError is a lexing or parsing error at a position in a config file.
type SyntaxError struct {
	File string
	Line int
	Msg  string
}

func (e *SyntaxError) Error() string {
	if e.File == "" {
		return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
	}
	return fmt.Sprintf("%s:%d: %s", e.File, e.Line, e.Msg)
}

// lex splits an nginx config into tokens, following ngx_conf_read_token:
//   - space, tab, CR, LF separate tokens;
//   - '{', '}' and ';' are always tokens of their own, even glued to a word;
//   - '#' starts a comment only at the start of a token ("a#b" is one word);
//   - quotes are recognised only at the start of a token, and a closing quote
//     must be followed by whitespace, ';', '{', ')' or end of input;
//   - "${var}" inside a word does not open a block;
//   - backslash escapes the next character; \" \' \\ \t \r \n are translated,
//     anything else (e.g. regex "\.") is kept verbatim.
func lex(data []byte) ([]token, error) {
	l := &lexer{data: data, line: 1}
	for {
		tok, ok, err := l.next()
		if err != nil {
			return nil, err
		}
		if !ok {
			return l.toks, nil
		}
		l.toks = append(l.toks, tok)
	}
}

type lexer struct {
	data []byte
	pos  int
	line int
	toks []token
}

func (l *lexer) errf(line int, format string, args ...any) error {
	return &SyntaxError{Line: line, Msg: fmt.Sprintf(format, args...)}
}

func (l *lexer) next() (token, bool, error) {
	for l.pos < len(l.data) {
		c := l.data[l.pos]
		switch {
		case c == '\n':
			l.line++
			l.pos++
		case c == ' ' || c == '\t' || c == '\r':
			l.pos++
		case c == '#':
			for l.pos < len(l.data) && l.data[l.pos] != '\n' {
				l.pos++
			}
		case c == '{':
			l.pos++
			return token{tokLBrace, "{", l.line}, true, nil
		case c == '}':
			l.pos++
			return token{tokRBrace, "}", l.line}, true, nil
		case c == ';':
			l.pos++
			return token{tokSemicolon, ";", l.line}, true, nil
		case c == '"' || c == '\'':
			return l.quoted(c)
		default:
			return l.word()
		}
	}
	return token{}, false, nil
}

func (l *lexer) quoted(q byte) (token, bool, error) {
	start := l.line
	l.pos++ // opening quote
	var b strings.Builder
	for l.pos < len(l.data) {
		c := l.data[l.pos]
		switch {
		case c == '\\' && l.pos+1 < len(l.data):
			l.escape(&b)
			continue
		case c == q:
			l.pos++
			if l.pos < len(l.data) {
				switch n := l.data[l.pos]; n {
				case ' ', '\t', '\r', '\n', ';', '{', ')':
				default:
					return token{}, false, l.errf(l.line, "unexpected %q after quoted string", n)
				}
			}
			return token{tokWord, b.String(), start}, true, nil
		case c == '\n':
			l.line++
		}
		b.WriteByte(c)
		l.pos++
	}
	return token{}, false, l.errf(start, "unterminated %c-quoted string", q)
}

func (l *lexer) word() (token, bool, error) {
	start := l.line
	var b strings.Builder
	for l.pos < len(l.data) {
		c := l.data[l.pos]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';' || c == '{' || c == '}':
			return token{tokWord, b.String(), start}, true, nil
		case c == '\\' && l.pos+1 < len(l.data):
			l.escape(&b)
			continue
		case c == '$' && l.pos+1 < len(l.data) && l.data[l.pos+1] == '{':
			end := bytes.IndexByte(l.data[l.pos:], '}')
			if end < 0 {
				return token{}, false, l.errf(l.line, `unterminated "${" variable`)
			}
			b.Write(l.data[l.pos : l.pos+end+1])
			l.pos += end + 1
			continue
		}
		b.WriteByte(c)
		l.pos++
	}
	return token{tokWord, b.String(), start}, true, nil
}

// escape consumes a backslash and the character after it.
func (l *lexer) escape(b *strings.Builder) {
	c := l.data[l.pos+1]
	l.pos += 2
	switch c {
	case '"', '\'', '\\':
		b.WriteByte(c)
	case 't':
		b.WriteByte('\t')
	case 'r':
		b.WriteByte('\r')
	case 'n':
		b.WriteByte('\n')
	default:
		if c == '\n' {
			l.line++
		}
		b.WriteByte('\\')
		b.WriteByte(c)
	}
}
