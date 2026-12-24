// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestServe(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "apt")
	for path, data := range map[string]string{
		"secret":                                      "no",
		"apt/dists/stable/InRelease":                  "signed",
		"apt/dists/stable/.InRelease.x1Y2":            "partial upload",
		"apt/pool/copan-agent_0.3.0~rc.1_amd64.deb":   "deb",
		"apt/dists/stable/main/binary-amd64/Packages": "index",
	} {
		os.MkdirAll(filepath.Dir(filepath.Join(parent, path)), 0o755)
		if err := os.WriteFile(filepath.Join(parent, path), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../../secret", filepath.Join(dir, "pool", "link")); err != nil {
		t.Fatal(err)
	}

	r := chi.NewRouter()
	r.Get("/apt/*", Apt(dir))
	r.Get("/install.sh", InstallScript)
	srv := httptest.NewServer(r)
	defer srv.Close()

	for path, want := range map[string]string{
		"/apt/dists/stable/InRelease":                  "signed",
		"/apt/dists/stable/main/binary-amd64/Packages": "index",
		"/apt/pool/copan-agent_0.3.0~rc.1_amd64.deb":   "deb",
		"/apt/pool/copan-agent_0.3.0%7erc.1_amd64.deb": "deb", // as apt asks for it
		"/apt/":                             "",
		"/apt/dists/stable":                 "", // no listings
		"/apt/dists/stable/":                "",
		"/apt/dists/stable/.InRelease.x1Y2": "",
		"/apt/dists/canary/InRelease":       "",
		"/apt/pool/link":                    "",
		"/apt/..%2fsecret":                  "",
		"/apt/pool/..%2f..%2fsecret":        "",
	} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if want == "" && resp.StatusCode != 404 || want != "" && (resp.StatusCode != 200 || string(body) != want) {
			t.Errorf("GET %s = %d %q, want %q", path, resp.StatusCode, body, want)
		}
	}

	resp, err := http.Get(srv.URL + "/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if !strings.HasPrefix(string(body), "#!/bin/sh") || !strings.Contains(resp.Header.Get("Content-Type"), "shellscript") {
		t.Errorf("install.sh: %.40q %s", body, resp.Header.Get("Content-Type"))
	}
}
