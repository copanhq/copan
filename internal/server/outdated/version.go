// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package outdated knows the latest released version of each direct
// dependency in the fleet (Packagist, npm, PyPI, looked up daily) and
// how far behind each site is.
package outdated

import (
	"regexp"
	"strings"

	"github.com/copanhq/copan/internal/server/vulns"
)

// Update kinds, from the smallest step to the biggest.
const (
	UpToDate = ""
	Patch    = "patch"
	Minor    = "minor"
	Major    = "major"
)

var (
	// Composer's version_normalized of a stable release: 11.46.1.0.
	composerStable = regexp.MustCompile(`^\d+(\.\d+)*$`)
	// semver without a pre-release part (1.2.3, not 1.2.3-rc.1).
	npmStable = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	// PEP 440 final releases and post-releases: 4.2, 4.2.1, 2.0.post1.
	pypiStable = regexp.MustCompile(`^\d+(\.\d+)*(\.post\d+)?$`)
)

// norm drops the "v" prefix Composer tags often carry.
func norm(v string) string {
	return strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(v), "v"), "V")
}

// Compare orders versions numerically, part by part.
func Compare(a, b string) int { return vulns.CompareVersions(norm(a), norm(b)) }

// MajorKey groups versions that are compatible by convention: the major
// number, or for 0.x the minor too ("0.24"), since 0.x minors break.
func MajorKey(v string) string {
	parts := strings.SplitN(norm(v), ".", 3)
	if parts[0] == "0" && len(parts) > 1 {
		return "0." + parts[1]
	}
	return parts[0]
}

// isRelease reports whether v is a version at all (not dev-main, a git hash).
func isRelease(v string) bool {
	v = norm(v)
	return v != "" && v[0] >= '0' && v[0] <= '9'
}

// Update is how a site's version compares to the registry.
type Update struct {
	Latest          string `json:"latest"`            // newest stable release
	LatestSameMajor string `json:"latest_same_major"` // newest in the site's major, "" if none
	// The step to the newest release: patch, minor, major, or "" when up to
	// date (or the version isn't a release: dev-main).
	Kind string `json:"update"`
}

// Classify compares a site's version with the latest releases.
func Classify(current, latest string, byMajor map[string]string) Update {
	u := Update{Latest: latest}
	if !isRelease(current) || latest == "" {
		return u
	}
	u.LatestSameMajor = byMajor[MajorKey(current)]
	if Compare(current, latest) >= 0 {
		return u // up to date, or ahead (a pre-release of the next version)
	}
	if MajorKey(latest) != MajorKey(current) {
		u.Kind = Major
		return u
	}
	c, l := strings.Split(norm(current), "."), strings.Split(norm(latest), ".")
	if len(c) > 1 && len(l) > 1 && c[1] != l[1] {
		u.Kind = Minor
	} else {
		u.Kind = Patch
	}
	return u
}
