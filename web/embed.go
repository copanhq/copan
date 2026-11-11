// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package web embeds the built dashboard (web/dist) into copan-server.
// Build it with `npm ci && npm run build` in this directory. dist/.gitkeep is
// committed so the Go build works without Node; the server then says so
// instead of showing the app.
package web

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var dist embed.FS

// Handler serves the dashboard: built files, and index.html for every other
// path so client-side routes (/servers/3) work on reload.
func Handler() http.Handler {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err) // the embed directive guarantees dist exists
	}
	return newHandler(sub)
}

func newHandler(files fs.FS) http.Handler {
	index, indexErr := fs.ReadFile(files, "index.html")
	server := http.FileServerFS(files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		// Styles allow inline: Recharts and Base UI set style attributes.
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")

		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name != "" && name != "index.html" {
			if fi, err := fs.Stat(files, name); err == nil && !fi.IsDir() {
				if strings.HasPrefix(name, "assets/") {
					h.Set("Cache-Control", "public, max-age=31536000, immutable") // names are content-hashed
				} else {
					h.Set("Cache-Control", "no-cache")
				}
				server.ServeHTTP(w, r)
				return
			}
			if path.Ext(name) != "" { // a missing file, not a client-side route
				http.NotFound(w, r)
				return
			}
		}
		if indexErr != nil {
			http.Error(w, "The dashboard wasn't built into this binary. Run `npm ci && npm run build` in web/, then rebuild copan-server.", http.StatusServiceUnavailable)
			return
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-cache") // always pick up a new deploy's asset names
		w.Write(index)
	})
}
