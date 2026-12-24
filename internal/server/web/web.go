// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package web serves what monitored servers fetch over plain HTTP: the
// install script and the apt repository with the agent.
package web

import (
	"bytes"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/copanhq/copan/deploy"
)

var started = time.Now()

// InstallScript serves deploy/install.sh as embedded at build time.
func InstallScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, "install.sh", started, bytes.NewReader(deploy.InstallScript))
}

// Apt serves the files of the apt repository in dir, mounted at /apt/*.
// `copan-release publish` uploads it, already signed: this server can't sign
// packages, only hand them out. No directory listings, no dot files (rsync's
// partial uploads), and nothing outside dir, symlinks included.
func Apt(dir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// The decoded path: apt asks for "~" as "%7e".
		name, ok := strings.CutPrefix(r.URL.Path, "/apt/")
		if !ok || name == "" || strings.HasPrefix(name, ".") || strings.Contains(name, "/.") {
			http.NotFound(w, r)
			return
		}
		f, err := os.OpenInRoot(dir, name)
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
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-cache") // InRelease and Packages change in place
		http.ServeContent(w, r, "", fi.ModTime(), f)
	}
}
