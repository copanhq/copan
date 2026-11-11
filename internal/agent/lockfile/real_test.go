// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package lockfile

import (
	"os"
	"slices"
	"testing"
)

// The lock files under testdata/real were written by the real tools for the
// same manifest (see testdata/real/README.md). Every tool must report the same
// packages with the same direct/dev flags as the reference (npm, uv).
func TestRealLocksAgree(t *testing.T) {
	groups := map[string][]string{
		"npm": {"pnpm", "yarn1", "yarn4", "bun"},
		"uv":  {"poetry"},
	}
	for ref, others := range groups {
		want := realScan(t, ref)
		if len(want.Packages) < 10 {
			t.Fatalf("%s: only %d packages: %q", ref, len(want.Packages), short(want.Packages))
		}
		for _, tool := range others {
			got := realScan(t, tool)
			if !slices.Equal(short(got.Packages), short(want.Packages)) {
				t.Errorf("%s disagrees with %s:\n got %q\nwant %q", tool, ref, short(got.Packages), short(want.Packages))
			}
		}
	}
}

func realScan(t *testing.T, tool string) Result {
	t.Helper()
	root, err := os.OpenRoot("testdata/real")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	res := Scan(root.FS(), "/"+tool)
	if len(res.Files) != 1 || len(res.Warnings) != 0 {
		t.Errorf("%s: files %v, warnings %q", tool, res.Files, res.Warnings)
	}
	return res
}

func TestRealLocksExpected(t *testing.T) {
	check(t, realScan(t, "npm"), []string{
		"@sindresorhus/is@4.6.0 +direct",
		"ansi-styles@4.3.0 +dev",
		"chalk@4.1.2 +direct +dev",
		"color-convert@2.0.1 +dev",
		"color-name@1.1.4 +dev",
		"debug@2.6.9 +direct",
		"has-flag@4.0.0 +direct",
		"left-pad@1.3.0 +direct",
		"ms@2.0.0",
		"ms@2.1.3 +direct",
		"react@19.2.0 +direct",
		"react-dom@19.2.0 +direct",
		"scheduler@0.27.0",
		"supports-color@7.2.0 +dev",
		"typescript@5.9.3 +direct +dev",
	}, []string{})
}
