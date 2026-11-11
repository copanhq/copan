// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestHandler(t *testing.T) {
	h := newHandler(fstest.MapFS{
		"index.html":      {Data: []byte("<!doctype html>app")},
		"favicon.svg":     {Data: []byte("<svg/>")},
		"assets/app-1.js": {Data: []byte("js")},
	})
	for _, c := range []struct {
		path, body, cache string
		code              int
	}{
		{"/", "<!doctype html>app", "no-cache", 200},
		{"/servers/3", "<!doctype html>app", "no-cache", 200}, // client-side route on reload
		{"/assets/app-1.js", "js", "public, max-age=31536000, immutable", 200},
		{"/favicon.svg", "<svg/>", "no-cache", 200},
		{"/assets/gone-2.js", "", "", 404},                           // a missing asset must not return HTML
		{"/../../etc/passwd", "<!doctype html>app", "no-cache", 200}, // cleaned to a route: only embedded files are reachable
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, c.path, nil))
		if w.Code != c.code || (c.body != "" && !strings.Contains(w.Body.String(), c.body)) || (c.cache != "" && w.Header().Get("Cache-Control") != c.cache) {
			t.Errorf("%s: %d %q cache=%q", c.path, w.Code, w.Body.String(), w.Header().Get("Cache-Control"))
		}
		if w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: security headers missing", c.path)
		}
	}
}

func TestHandlerNotBuilt(t *testing.T) {
	w := httptest.NewRecorder()
	newHandler(fstest.MapFS{".gitkeep": {}}).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "npm run build") {
		t.Errorf("%d %q", w.Code, w.Body.String())
	}
}
