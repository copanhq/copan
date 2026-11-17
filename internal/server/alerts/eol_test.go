// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package alerts

import (
	"slices"
	"testing"

	"github.com/copanhq/copan/internal/server/vulns"
)

func TestAlertableEOL(t *testing.T) {
	st := func(slug, label, status, pkg string) vulns.Status {
		return vulns.Status{Component: vulns.Component{Product: vulns.Product{Slug: slug, Label: label}, Version: "x", Package: pkg}, Cycle: "c", Status: status}
	}
	ubuntu := func(status string) vulns.Status { return st("ubuntu", "Ubuntu", status, "") }
	distroSSL := st("openssl", "OpenSSL", vulns.EOLEnded, "libssl3t64 3.0.13-0ubuntu3.6")
	ownSSL := st("openssl", "OpenSSL (nginx)", vulns.EOLEnded, "")
	for name, tt := range map[string]struct {
		in   []vulns.Status
		want []string
	}{
		"distro OpenSSL on a supported OS": {in: []vulns.Status{ubuntu(vulns.EOLSupported), distroSSL}},
		"distro OpenSSL, OS ending soon":   {in: []vulns.Status{ubuntu(vulns.EOLSoon), distroSSL}},
		"distro OpenSSL, untracked OS":     {in: []vulns.Status{distroSSL}},
		"distro OpenSSL on an ended OS": {
			in: []vulns.Status{ubuntu(vulns.EOLEnded), distroSSL}, want: []string{"Ubuntu c", "OpenSSL c"},
		},
		"self-built OpenSSL always alerts": {
			in: []vulns.Status{ubuntu(vulns.EOLSupported), distroSSL, ownSSL}, want: []string{"OpenSSL (nginx) c"},
		},
		"supported statuses never alert": {in: []vulns.Status{ubuntu(vulns.EOLSupported), st("openssl", "OpenSSL", vulns.EOLSupported, "")}},
	} {
		var got []string
		for _, s := range alertableEOL(tt.in) {
			got = append(got, s.Name())
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}
