// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package rollout

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/copanhq/copan/internal/agent/update"
)

func TestFetchRelease(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	bin := []byte("agent 0.3.0 amd64")
	sum := sha256.Sum256(bin)
	m, _ := json.Marshal(update.Manifest{Version: "0.3.0", Arch: "amd64", SHA256: update.HashHex(sum[:]), Size: int64(len(bin))})
	files := map[string][]byte{
		"/v0.3.0/copan-agent-linux-amd64":               bin,
		"/v0.3.0/copan-agent-linux-amd64.manifest.json": m,
		"/v0.3.0/copan-agent-linux-amd64.manifest.sig":  []byte(base64.StdEncoding.EncodeToString(update.Sign(priv, m))),
		"/v0.4.0/copan-agent-linux-amd64":               bin, // unsigned
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	defer srv.Close()

	dir := t.TempDir()
	bins, err := FetchRelease(t.Context(), srv.Client(), srv.URL, "v0.3.0", dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(bins) != 1 || filepath.Base(bins[0]) != "copan-agent-linux-amd64" {
		t.Fatalf("bins %v (arm64 is missing and must be skipped)", bins)
	}
	if rel, err := update.ReadSigned(bins[0], []ed25519.PublicKey{pub}); err != nil || rel.Version != "0.3.0" {
		t.Errorf("fetched release does not verify: %v", err)
	}

	if _, err := FetchRelease(t.Context(), srv.Client(), srv.URL, "0.4.0", t.TempDir()); err == nil || !strings.Contains(err.Error(), "signed") {
		t.Errorf("unsigned release: %v", err)
	}
	if _, err := FetchRelease(t.Context(), srv.Client(), srv.URL, "0.5.0", t.TempDir()); err == nil {
		t.Error("missing release fetched")
	}
	if _, err := FetchRelease(t.Context(), srv.Client(), srv.URL, "../x", t.TempDir()); err == nil {
		t.Error("bad version accepted")
	}
}
