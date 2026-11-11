// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package nginx

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

// render shows words quoted and punctuation bare, so a quoted "{" word is
// distinguishable from a real brace.
func render(toks []token) string {
	parts := make([]string, len(toks))
	for i, t := range toks {
		if t.kind == tokWord {
			parts[i] = strconv.Quote(t.val)
		} else {
			parts[i] = t.val
		}
	}
	return strings.Join(parts, " ")
}

func TestLex(t *testing.T) {
	tests := map[string]struct{ in, want string }{
		"no spaces":         {`server{listen 80;}`, `"server" { "listen" "80" ; }`},
		"comment":           {"a b; # c d;\ne;", `"a" "b" ; "e" ;`},
		"comment at eof":    {"a; # end", `"a" ;`},
		"hash mid-word":     {`a#b;`, `"a#b" ;`},
		"hash in quotes":    {`return 200 "ok #api\n";`, `"return" "200" "ok #api\n" ;`},
		"single quotes":     {`add_header X 'a b; c';`, `"add_header" "X" "a b; c" ;`},
		"semicolon in csp":  {`add_header CSP "default-src 'self'; img-src data:" always;`, `"add_header" "CSP" "default-src 'self'; img-src data:" "always" ;`},
		"escaped quote":     {`return 200 "say \"hi\"";`, `"return" "200" "say \"hi\"" ;`},
		"regex kept":        {`location ~ ^/(a|b)\.php$ {}`, `"location" "~" "^/(a|b)\\.php$" { }`},
		"quoted braces":     {`location ~ "^/[0-9]{4}/" {}`, `"location" "~" "^/[0-9]{4}/" { }`},
		"quoted brace word": {`a "{" '}';`, `"a" "{" "}" ;`},
		"dollar brace var":  {`return 200 ${scheme}x;`, `"return" "200" "${scheme}x" ;`},
		"empty quoted":      {`'' close;`, `"" "close" ;`},
		"crlf":              {"a b;\r\nc;\r\n", `"a" "b" ; "c" ;`},
		"tabs":              {"\tlisten\t80;", `"listen" "80" ;`},
		"quote then paren":  {`if ($a = "x") {}`, `"if" "($a" "=" "x" ")" { }`},
		"quote mid-word":    {`a"b";`, `"a\"b\"" ;`},
		"multiline quoted":  {"server_name a\n    \"~^x$\";", `"server_name" "a" "~^x$" ;`},
		"empty":             {"", ``},
		"only comments":     {"# a\n# b\n", ``},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			toks, err := lex([]byte(tt.in))
			if err != nil {
				t.Fatal(err)
			}
			if got := render(toks); got != tt.want {
				t.Errorf("\n got: %s\nwant: %s", got, tt.want)
			}
		})
	}
}

func TestLexLines(t *testing.T) {
	in := "a;\n\n\"multi\nline\" b;\r\n# c\nd {\n}\n"
	toks, err := lex([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []int{1, 1, 3, 4, 4, 6, 6, 7}
	if len(toks) != len(want) {
		t.Fatalf("got %d tokens (%s), want %d", len(toks), render(toks), len(want))
	}
	for i, tok := range toks {
		if tok.line != want[i] {
			t.Errorf("token %d %q: line %d, want %d", i, tok.val, tok.line, want[i])
		}
	}
}

func TestLexErrors(t *testing.T) {
	tests := map[string]struct {
		in   string
		line int
		msg  string
	}{
		"unterminated double": {"a;\nb \"abc;\n", 2, "unterminated \"-quoted string"},
		"unterminated single": {"b 'abc", 1, "unterminated '-quoted string"},
		"char after quote":    {"a\n\"x\"y;", 2, `unexpected 'y' after quoted string`},
		"unterminated var":    {"return ${x;", 1, `unterminated "${" variable`},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := lex([]byte(tt.in))
			se, ok := errors.AsType[*SyntaxError](err)
			if !ok {
				t.Fatalf("err = %v, want *SyntaxError", err)
			}
			if se.Line != tt.line || se.Msg != tt.msg {
				t.Errorf("got line %d %q, want line %d %q", se.Line, se.Msg, tt.line, tt.msg)
			}
		})
	}
}

// FuzzLex: lex, buildTree and Extract must never panic on any input.
//
//	go test -fuzz=FuzzLex -fuzztime=30s ./internal/agent/nginx
func FuzzLex(f *testing.F) {
	for _, s := range []string{
		"server{listen 80;}", `a "b\"c" 'd';`, "x ${y}z;", "a\\", `"x"`, "# c\n{", "location ~ \"{4}\" {}",
		"http{upstream u{server unix:;}server{listen [::]:;proxy_pass http://unix:;fastcgi_pass u;return 301;}}",
		"http{server{location /{proxy_pass https://[::1;alias;}}}",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		toks, err := lex(data)
		if err != nil {
			return
		}
		dirs, err := buildTree(toks, "/fuzz.conf")
		if err != nil {
			return
		}
		_, _ = Extract(dirs)
	})
}
