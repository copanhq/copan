// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package outdated

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrNotFound: the registry doesn't know the package (private, or from
// another repository). Stored, so it isn't asked again until the recheck.
var ErrNotFound = errors.New("not in the registry")

// Release is what a registry says about a package.
type Release struct {
	Latest  string
	ByMajor map[string]string // MajorKey → newest stable release
}

// Registry looks packages up on Packagist, npm and PyPI.
type Registry struct {
	Packagist string // default https://repo.packagist.org
	NPM       string // default https://registry.npmjs.org
	PyPI      string // default https://pypi.org
	HTTP      *http.Client
}

func NewRegistry() *Registry {
	return &Registry{
		Packagist: "https://repo.packagist.org",
		NPM:       "https://registry.npmjs.org",
		PyPI:      "https://pypi.org",
		HTTP:      &http.Client{Timeout: time.Minute},
	}
}

// Lookup returns the latest releases of one package.
func (r *Registry) Lookup(ctx context.Context, ecosystem, name string) (Release, error) {
	switch ecosystem {
	case "composer":
		return r.packagist(ctx, name)
	case "npm":
		return r.npm(ctx, name)
	case "pypi":
		return r.pypi(ctx, name)
	}
	return Release{}, fmt.Errorf("unknown ecosystem %q", ecosystem)
}

// get decodes a JSON document. Big npm and PyPI documents are tens of
// megabytes (typescript, boto3); 64 MiB is the cap.
func (r *Registry) get(ctx context.Context, u, accept string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "copan-server (+https://github.com/copanhq/copan)")
	resp, err := r.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return ErrNotFound
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(out)
}

// release picks the newest stable version overall and per major.
func release(versions []string, stable func(string) bool) Release {
	rel := Release{ByMajor: map[string]string{}}
	for _, v := range versions {
		if !stable(v) {
			continue
		}
		v = norm(v)
		if rel.Latest == "" || Compare(v, rel.Latest) > 0 {
			rel.Latest = v
		}
		k := MajorKey(v)
		if cur, ok := rel.ByMajor[k]; !ok || Compare(v, cur) > 0 {
			rel.ByMajor[k] = v
		}
	}
	return rel
}

// packagist reads https://repo.packagist.org/p2/{vendor}/{name}.json: tagged
// releases only (branches are in ~dev.json), in the minified format where
// every entry repeats the keys that change, version among them.
func (r *Registry) packagist(ctx context.Context, name string) (Release, error) {
	if strings.Count(name, "/") != 1 {
		return Release{}, ErrNotFound
	}
	var doc struct {
		Packages map[string][]struct {
			Version           string `json:"version"`
			VersionNormalized string `json:"version_normalized"`
		} `json:"packages"`
	}
	u := strings.TrimRight(r.Packagist, "/") + "/p2/" + strings.ToLower(name) + ".json"
	if err := r.get(ctx, u, "application/json", &doc); err != nil {
		return Release{}, err
	}
	var versions []string
	for _, e := range doc.Packages[strings.ToLower(name)] {
		// Stability from the normalized form: 11.0.0.0-beta1 is a beta, whatever the tag says.
		if composerStable.MatchString(e.VersionNormalized) {
			versions = append(versions, e.Version)
		}
	}
	if len(versions) == 0 {
		return Release{}, ErrNotFound
	}
	return release(versions, func(v string) bool { return isRelease(v) }), nil
}

// npm reads the abbreviated install metadata (a fraction of the full
// document). Latest is the "latest" dist-tag, as `npm install` picks it.
func (r *Registry) npm(ctx context.Context, name string) (Release, error) {
	var doc struct {
		DistTags map[string]string          `json:"dist-tags"`
		Versions map[string]json.RawMessage `json:"versions"`
	}
	// Scoped names keep the @ and escape the slash: @scope%2Fname.
	u := strings.TrimRight(r.NPM, "/") + "/" + strings.Replace(url.PathEscape(name), "%40", "@", 1)
	if err := r.get(ctx, u, "application/vnd.npm.install-v1+json", &doc); err != nil {
		return Release{}, err
	}
	versions := make([]string, 0, len(doc.Versions))
	for v := range doc.Versions {
		versions = append(versions, v)
	}
	rel := release(versions, npmStable.MatchString)
	if tag := doc.DistTags["latest"]; npmStable.MatchString(tag) {
		rel.Latest = tag // the maintainer's choice, even if a later 2.x patch exists on an old line
	}
	if rel.Latest == "" {
		return Release{}, ErrNotFound
	}
	return rel, nil
}

// pypi reads https://pypi.org/pypi/{name}/json. A release whose every file
// was yanked, or that has no files, isn't installable and doesn't count.
func (r *Registry) pypi(ctx context.Context, name string) (Release, error) {
	var doc struct {
		Releases map[string][]struct {
			Yanked bool `json:"yanked"`
		} `json:"releases"`
	}
	u := strings.TrimRight(r.PyPI, "/") + "/pypi/" + url.PathEscape(name) + "/json"
	if err := r.get(ctx, u, "application/json", &doc); err != nil {
		return Release{}, err
	}
	var versions []string
	for v, files := range doc.Releases {
		for _, f := range files {
			if !f.Yanked {
				versions = append(versions, v)
				break
			}
		}
	}
	rel := release(versions, pypiStable.MatchString)
	if rel.Latest == "" {
		return Release{}, ErrNotFound
	}
	return rel, nil
}
