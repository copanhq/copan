// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package config loads and validates /etc/copan/agent.yaml.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	DefaultPath      = "/etc/copan/agent.yaml"
	DefaultTokenFile = "/var/lib/copan/token" // written by the agent on enrollment: must be in its state dir, not /etc
	DefaultQueueDir  = "/var/lib/copan/queue"
)

type Stack string

const (
	StackLaravel Stack = "laravel"
	StackDjango  Stack = "django"
	StackNextJS  Stack = "nextjs"
)

func (s Stack) Valid() bool {
	switch s {
	case StackLaravel, StackDjango, StackNextJS:
		return true
	}
	return false
}

type Config struct {
	ServerURL string   `yaml:"server_url"`
	TokenFile string   `yaml:"token_file"`
	QueueDir  string   `yaml:"queue_dir"` // disk buffer for unsent data
	Sites     []Site   `yaml:"sites"`
	Services  Services `yaml:"services"`
}

// Services adjusts which systemd units the agent reports. Entries are unit
// names or path.Match patterns ("horizon-*.service"); a name without a
// ".service" suffix gets one ("horizon" → "horizon.service").
type Services struct {
	Watch  []string `yaml:"watch"`  // added to the built-in list
	Ignore []string `yaml:"ignore"` // wins over both lists
}

// Site is a manual override. It is merged into a discovered site with the same
// domain, or added as a new site when discovery found nothing (e.g. Next.js
// behind proxy_pass). Empty fields mean "keep what discovery found".
type Site struct {
	Domain    string `yaml:"domain"`
	Path      string `yaml:"path"`
	Stack     Stack  `yaml:"stack"`
	HealthURL string `yaml:"health_url"`
	// Sent as "Authorization: Bearer …" to health_url (docs/app-health.md).
	HealthToken string            `yaml:"health_token"`
	Runtime     map[string]string `yaml:"runtime"` // e.g. {node: "20.11"}
}

// Load reads and validates the config file. A missing file yields an error
// matching errors.Is(err, fs.ErrNotExist) so callers can decide whether it's fatal.
func Load(p string) (*Config, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return cfg, nil
}

// Parse decodes YAML strictly (unknown keys are errors), applies defaults and validates.
func Parse(data []byte) (*Config, error) {
	cfg := &Config{}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Default is the config used when the file does not exist (scan only).
func Default() *Config {
	cfg := &Config{}
	cfg.applyDefaults()
	return cfg
}

func (c *Config) applyDefaults() {
	if c.TokenFile == "" {
		c.TokenFile = DefaultTokenFile
	}
	if c.QueueDir == "" {
		c.QueueDir = DefaultQueueDir
	}
	c.ServerURL = strings.TrimRight(c.ServerURL, "/")
	for i := range c.Sites {
		c.Sites[i].Domain = strings.ToLower(strings.TrimSpace(c.Sites[i].Domain))
	}
	c.Services.Watch = normalizeUnits(c.Services.Watch)
	c.Services.Ignore = normalizeUnits(c.Services.Ignore)
}

// Validate checks everything that matters for both scan and run.
func (c *Config) Validate() error {
	var errs []error
	if c.ServerURL != "" {
		if err := validateServerURL(c.ServerURL); err != nil {
			errs = append(errs, fmt.Errorf("server_url: %w", err))
		}
	}
	if !path.IsAbs(c.TokenFile) {
		errs = append(errs, fmt.Errorf("token_file: must be an absolute path, got %q", c.TokenFile))
	}
	if !path.IsAbs(c.QueueDir) {
		errs = append(errs, fmt.Errorf("queue_dir: must be an absolute path, got %q", c.QueueDir))
	}
	seen := make(map[string]int, len(c.Sites))
	for i, s := range c.Sites {
		prefix := fmt.Sprintf("sites[%d]", i)
		if s.Domain != "" {
			prefix = fmt.Sprintf("sites[%d] (%s)", i, s.Domain)
		}
		switch {
		case s.Domain == "":
			errs = append(errs, fmt.Errorf("%s: domain is required", prefix))
		case strings.Contains(s.Domain, "/") || strings.Contains(s.Domain, ":"):
			errs = append(errs, fmt.Errorf("%s: domain must be a bare hostname, without scheme, port or path", prefix))
		}
		if j, dup := seen[s.Domain]; dup && s.Domain != "" {
			errs = append(errs, fmt.Errorf("%s: duplicate of sites[%d]", prefix, j))
		}
		seen[s.Domain] = i
		if s.Path != "" && !path.IsAbs(s.Path) {
			errs = append(errs, fmt.Errorf("%s: path must be absolute, got %q", prefix, s.Path))
		}
		if s.Stack != "" && !s.Stack.Valid() {
			errs = append(errs, fmt.Errorf("%s: stack must be one of laravel, django, nextjs, got %q", prefix, s.Stack))
		}
		if s.HealthURL != "" {
			u, err := url.Parse(s.HealthURL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				errs = append(errs, fmt.Errorf("%s: health_url must be an absolute http(s) URL, got %q", prefix, s.HealthURL))
			}
		}
		if s.HealthToken != "" && s.HealthURL == "" {
			errs = append(errs, fmt.Errorf("%s: health_token without health_url", prefix))
		}
	}
	for _, list := range []struct {
		name  string
		units []string
	}{{"services.watch", c.Services.Watch}, {"services.ignore", c.Services.Ignore}} {
		for i, u := range list.units {
			if _, err := path.Match(u, ""); err != nil || u == ".service" || strings.Contains(u, "/") {
				errs = append(errs, fmt.Errorf("%s[%d]: invalid unit pattern %q", list.name, i, u))
			}
		}
	}
	return errors.Join(errs...)
}

func normalizeUnits(units []string) []string {
	out := make([]string, 0, len(units))
	for _, u := range units {
		u = strings.TrimSpace(u)
		if u != "" && !strings.HasSuffix(u, ".service") && !strings.HasSuffix(u, "*") {
			u += ".service"
		}
		out = append(out, u)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ValidateForRun adds the checks only the long-running agent needs.
func (c *Config) ValidateForRun() error {
	if c.ServerURL == "" {
		return errors.New("server_url is required for run")
	}
	return nil
}

// validateServerURL requires https, except for loopback hosts (local dev).
func validateServerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Host == "" {
		return fmt.Errorf("must be an absolute URL, got %q", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("must not contain a query or fragment, got %q", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopback(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("must use https (http is allowed only for localhost), got %q", raw)
	default:
		return fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
