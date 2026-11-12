// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseValid(t *testing.T) {
	cfg, err := Parse([]byte(`
server_url: https://monitor.company.tm/
sites:
  - domain: Shop.Company.tm
    path: /var/www/shop-front
    stack: nextjs
    health_url: http://127.0.0.1:3000/api/_health
    runtime:
      node: "20.11"
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerURL != "https://monitor.company.tm" {
		t.Errorf("ServerURL = %q, want trailing slash trimmed", cfg.ServerURL)
	}
	if cfg.TokenFile != DefaultTokenFile {
		t.Errorf("TokenFile = %q, want default %q", cfg.TokenFile, DefaultTokenFile)
	}
	if cfg.QueueDir != DefaultQueueDir {
		t.Errorf("QueueDir = %q, want default %q", cfg.QueueDir, DefaultQueueDir)
	}
	if len(cfg.Sites) != 1 || cfg.Sites[0].Domain != "shop.company.tm" || cfg.Sites[0].Runtime["node"] != "20.11" {
		t.Errorf("Sites = %+v", cfg.Sites)
	}
	if err := cfg.ValidateForRun(); err != nil {
		t.Errorf("ValidateForRun: %v", err)
	}
}

func TestParseServices(t *testing.T) {
	cfg, err := Parse([]byte(`
services:
  watch: [horizon, "queue-*.service", "landing.service", "worker-*"]
  ignore: [docker.service, "php7.4-fpm"]
`))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"horizon.service", "queue-*.service", "landing.service", "worker-*"}; !slices.Equal(cfg.Services.Watch, want) {
		t.Errorf("watch = %q, want %q", cfg.Services.Watch, want)
	}
	if want := []string{"docker.service", "php7.4-fpm.service"}; !slices.Equal(cfg.Services.Ignore, want) {
		t.Errorf("ignore = %q, want %q", cfg.Services.Ignore, want)
	}

	_, err = Parse([]byte("services:\n  watch: [\"bad[\"]\n  ignore: [\"/etc/x.service\"]\n"))
	for _, want := range []string{`services.watch[0]: invalid unit pattern "bad[.service"`, `services.ignore[0]: invalid unit pattern "/etc/x.service"`} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want containing %q", err, want)
		}
	}
}

func TestParseEmpty(t *testing.T) {
	cfg, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TokenFile != DefaultTokenFile {
		t.Errorf("TokenFile = %q", cfg.TokenFile)
	}
	if cfg.ValidateForRun() == nil {
		t.Error("ValidateForRun: want error without server_url")
	}
}

func TestParseErrors(t *testing.T) {
	tests := map[string]struct {
		yaml string
		want string
	}{
		"unknown key":      {"server_ulr: https://x.tm\n", "field server_ulr not found"},
		"http server":      {"server_url: http://monitor.company.tm\n", "must use https"},
		"relative token":   {"token_file: token\n", "token_file: must be an absolute path"},
		"relative queue":   {"queue_dir: queue\n", "queue_dir: must be an absolute path"},
		"missing domain":   {"sites:\n  - path: /var/www/a\n", "domain is required"},
		"domain with url":  {"sites:\n  - domain: https://a.tm\n", "bare hostname"},
		"duplicate domain": {"sites:\n  - domain: a.tm\n  - domain: A.tm\n", "duplicate of sites[0]"},
		"relative path":    {"sites:\n  - domain: a.tm\n    path: www/a\n", "path must be absolute"},
		"bad stack":        {"sites:\n  - domain: a.tm\n    stack: rails\n", "stack must be one of"},
		"bad health url":   {"sites:\n  - domain: a.tm\n    health_url: /api/_health\n", "health_url must be"},
		"token, no url":    {"sites:\n  - domain: a.tm\n    health_token: x\n", "health_token without health_url"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tt.yaml))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestParseAllowsLoopbackHTTP(t *testing.T) {
	for _, u := range []string{"http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080"} {
		if _, err := Parse([]byte("server_url: " + u + "\n")); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestLoadMissing(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "agent.yaml"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %v, want fs.ErrNotExist", err)
	}
}

func TestLoadExample(t *testing.T) {
	p := filepath.Join("..", "..", "..", "deploy", "agent.yaml")
	if _, err := os.Stat(p); err != nil {
		t.Skip("deploy/agent.yaml not present")
	}
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
}
