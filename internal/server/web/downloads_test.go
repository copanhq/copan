// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestDownloads(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "copan-agent-linux-amd64"), []byte("ELF..."), 0o644)
	os.WriteFile(filepath.Join(dir, "copan-agent-linux-amd64.sha256"), []byte("abc  copan-agent-linux-amd64\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("no"), 0o644)
	os.Mkdir(filepath.Join(dir, "copan-agent-linux-arm64"), 0o755) // a directory must not be served
	os.MkdirAll(filepath.Join(dir, "0.2.0"), 0o755)
	os.WriteFile(filepath.Join(dir, "0.2.0", "copan-agent-linux-amd64"), []byte("ELF 0.2.0"), 0o644)
	os.WriteFile(filepath.Join(dir, "0.2.0", "secret.txt"), []byte("no"), 0o644)

	r := chi.NewRouter()
	r.Get("/download/{file}", Downloads(dir))
	r.Get("/download/{version}/{file}", Downloads(dir))
	r.Get("/install.sh", InstallScript)
	srv := httptest.NewServer(r)
	defer srv.Close()

	for path, want := range map[string]int{
		"/download/copan-agent-linux-amd64":            200,
		"/download/copan-agent-linux-amd64.sha256":     200,
		"/download/copan-agent-linux-arm64":            404, // directory
		"/download/copan-agent-linux-386":              404, // not an allowed name
		"/download/secret.txt":                         404,
		"/download/..%2fsecret.txt":                    404,
		"/download/copan-agent-linux-amd64%2f..%2f..":  404,
		"/install.sh":                                  200,
		"/download/0.2.0/copan-agent-linux-amd64":      200,
		"/download/0.2.0/copan-agent-linux-arm64":      404, // not built
		"/download/0.2.0/secret.txt":                   404,
		"/download/0.3.0/copan-agent-linux-amd64":      404,
		"/download/latest/copan-agent-linux-amd64":     404, // not a version
		"/download/..%2f0.2.0/copan-agent-linux-amd64": 404,
	} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s = %d, want %d", path, resp.StatusCode, want)
		}
	}

	resp, err := http.Get(srv.URL + "/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 64)
	n, _ := resp.Body.Read(buf)
	if !strings.HasPrefix(string(buf[:n]), "#!/bin/sh") || !strings.Contains(resp.Header.Get("Content-Type"), "shellscript") {
		t.Errorf("install.sh: %q %s", buf[:n], resp.Header.Get("Content-Type"))
	}
}
