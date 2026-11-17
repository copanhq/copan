// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package rollout

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/copanhq/copan/internal/agent/update"
)

// GitHubReleases is where the release workflow publishes; a fork or a mirror
// passes its own base URL.
const GitHubReleases = "https://github.com/copanhq/copan/releases/download"

// Arches the release workflow builds.
var Arches = []string{"amd64", "arm64"}

var errNotFound = errors.New("not found")

// FetchRelease downloads the signed agent binaries of version (tag
// "v"+version) from base into dir, with their manifests and signatures, and
// returns the binaries' paths for AddRelease. An architecture missing from
// the release is skipped; none at all is an error. Nothing is trusted here:
// AddRelease verifies the signatures.
func FetchRelease(ctx context.Context, hc *http.Client, base, version, dir string) ([]string, error) {
	version = strings.TrimPrefix(version, "v")
	if !update.ValidVersion(version) {
		return nil, fmt.Errorf("%q is not a release version", version)
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	prefix := strings.TrimRight(base, "/") + "/v" + version + "/"
	var bins []string
	for _, arch := range Arches {
		name := "copan-agent-linux-" + arch
		err := download(ctx, hc, prefix+name, filepath.Join(dir, name), update.MaxSize)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, suffix := range []string{update.ManifestSuffix, update.SignatureSuffix} {
			if err := download(ctx, hc, prefix+name+suffix, filepath.Join(dir, name+suffix), 64<<10); err != nil {
				return nil, fmt.Errorf("%s%s: %w (is the release signed?)", name, suffix, err)
			}
		}
		bins = append(bins, filepath.Join(dir, name))
	}
	if len(bins) == 0 {
		return nil, fmt.Errorf("no agent binaries at %s", prefix)
	}
	return bins, nil
}

func download(ctx context.Context, hc *http.Client, url, dst string, limit int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return fmt.Errorf("GET %s: %w", url, errNotFound)
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, limit+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > limit {
		err = fmt.Errorf("GET %s: larger than %d bytes", url, limit)
	}
	return err
}
