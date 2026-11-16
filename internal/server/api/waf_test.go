// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
)

// wafMode reads what ingest stores: protojson of the agent's Site.
func TestWafModeFromStoredDetail(t *testing.T) {
	for mode, want := range map[agentv1.WafMode]string{
		agentv1.WafMode_WAF_MODE_OFF:            "off",
		agentv1.WafMode_WAF_MODE_DETECTION_ONLY: "detection_only",
		agentv1.WafMode_WAF_MODE_ON:             "on",
		agentv1.WafMode_WAF_MODE_UNSPECIFIED:    "",
	} {
		raw, err := protojson.Marshal(&agentv1.Site{Modsecurity: &agentv1.ModSecurity{Mode: mode, Crs: true}})
		if err != nil {
			t.Fatal(err)
		}
		if got := wafMode(raw); got != want {
			t.Errorf("%v: wafMode(%s) = %q, want %q", mode, raw, got, want)
		}
	}
	for _, raw := range []string{`{}`, `{"source":"SOURCE_NGINX"}`, `not json`, ``} {
		if got := wafMode([]byte(raw)); got != "" {
			t.Errorf("wafMode(%q) = %q, want \"\" (old agent)", raw, got)
		}
	}
}

func TestNginxLabel(t *testing.T) {
	for _, tt := range [][3]string{
		{"nginx", "1.24.0", "1.24.0"},
		{"openresty", "1.25.3.1", "openresty 1.25.3.1"},
		{"", "1.26.2", "1.26.2"},
		{"angie", "", ""},
	} {
		if got := nginxLabel(tt[0], tt[1]); got != tt[2] {
			t.Errorf("nginxLabel(%q, %q) = %q, want %q", tt[0], tt[1], got, tt[2])
		}
	}
}
