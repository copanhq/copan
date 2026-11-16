// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package web serves what agents fetch over plain HTTP: the install script
// and the agent binaries.
package web

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/copanhq/copan/deploy"
)

// Only these names are ever served from the download dir: no path from the
// URL reaches the filesystem otherwise.
var downloadName = regexp.MustCompile(`^copan-agent-linux-(amd64|arm64)(\.sha256)?$`)

// Release directories: a semantic version, which has no "/" and no "..".
var versionDir = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

var started = time.Now()

// InstallScript serves deploy/install.sh as embedded at build time.
func InstallScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, "install.sh", started, bytes.NewReader(deploy.InstallScript))
}

// Downloads serves agent binaries and their .sha256 files from dir:
// /download/copan-agent-linux-amd64 (latest, for install.sh) and, mounted at
// /download/{version}/{file}, /download/0.2.0/copan-agent-linux-amd64 (the
// release the self-update rollout offers). `copan-server release add` puts
// them there.
func Downloads(dir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "file")
		if !downloadName.MatchString(name) {
			http.NotFound(w, r)
			return
		}
		path := filepath.Join(dir, name)
		if v := chi.URLParam(r, "version"); v != "" {
			if !versionDir.MatchString(v) || strings.Contains(v, "..") {
				http.NotFound(w, r)
				return
			}
			path = filepath.Join(dir, v, name)
		}
		f, err := os.Open(path)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		if filepath.Ext(name) == ".sha256" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "application/octet-stream")
		}
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeContent(w, r, name, fi.ModTime(), f)
	}
}
