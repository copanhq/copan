// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"encoding/json"
	"testing"
	"time"
)

func TestAgentUpdates(t *testing.T) {
	e := setup(t)
	now := time.Now()
	var a, b int64
	e.pool.QueryRow(t.Context(), `INSERT INTO servers (name, token_hash, last_seen_at, agent_version, host, update_state)
		VALUES ('web-a', 'a', $1, '0.1.0', '{"arch": "x86_64"}', 'idle') RETURNING id`, now).Scan(&a)
	e.pool.QueryRow(t.Context(), `INSERT INTO servers (name, token_hash, last_seen_at, agent_version, host, update_state, update_version, update_error)
		VALUES ('web-b', 'b', $1, '0.1.0', '{"arch": "aarch64"}', 'rolled_back', '0.2.0', 'did not report') RETURNING id`, now).Scan(&b)
	e.exec(`INSERT INTO servers (name, token_hash, last_seen_at, agent_version, host) VALUES ('web-old', 'c', $1, '0.0.9', '{"arch": "x86_64"}')`, now)
	e.exec(`INSERT INTO agent_releases (version, arch, manifest, signature, sha256, size) VALUES
		('0.2.0', 'amd64', '\x7b7d', '\x00', 'aa', 1), ('0.2.0', 'arm64', '\x7b7d', '\x00', 'bb', 1), ('0.1.5', 'amd64', '\x7b7d', '\x00', 'cc', 1)`)

	admin := e.client().login("admin@example.com")
	if code, body := admin.do("PUT", "/agent-updates/rollout", map[string]any{"target_version": "9.9.9", "max_parallel": 2}); code != 400 {
		t.Errorf("unknown release: %d %s", code, body)
	}
	if code, body := admin.do("PUT", "/agent-updates/rollout", map[string]any{"target_version": "0.2.0", "max_parallel": 0}); code != 400 {
		t.Errorf("max_parallel 0: %d %s", code, body)
	}
	code, body := admin.do("PUT", "/agent-updates/rollout", map[string]any{"target_version": "0.2.0", "canary_server_id": a, "max_parallel": 2, "paused": false})
	if code != 200 {
		t.Fatalf("set rollout: %d %s", code, body)
	}

	var got struct {
		Releases []struct {
			Version string   `json:"version"`
			Arches  []string `json:"arches"`
		} `json:"releases"`
		Rollout struct {
			TargetVersion  string     `json:"target_version"`
			CanaryServerID *int64     `json:"canary_server_id"`
			StartedAt      *time.Time `json:"started_at"`
		} `json:"rollout"`
		Servers []struct {
			Name   string `json:"name"`
			Phase  string `json:"phase"`
			Update *struct {
				State string `json:"state"`
				Error string `json:"error"`
			} `json:"update"`
		} `json:"servers"`
	}
	admin.get("/agent-updates", &got)
	if len(got.Releases) != 2 || got.Releases[0].Version != "0.2.0" || len(got.Releases[0].Arches) != 2 {
		t.Errorf("releases %+v", got.Releases)
	}
	if got.Rollout.TargetVersion != "0.2.0" || got.Rollout.CanaryServerID == nil || *got.Rollout.CanaryServerID != a || got.Rollout.StartedAt == nil {
		t.Errorf("rollout %+v", got.Rollout)
	}
	phases := map[string]string{}
	for _, s := range got.Servers {
		phases[s.Name] = s.Phase
	}
	if phases["web-a"] != "waiting" || phases["web-b"] != "failed" || phases["web-old"] != "manual" {
		t.Errorf("phases %v", phases)
	}

	// The servers page shows the update status.
	var servers []struct {
		Name   string          `json:"name"`
		Update json.RawMessage `json:"update"`
	}
	viewer := e.client().login("viewer@example.com")
	viewer.get("/servers", &servers)
	for _, s := range servers {
		if s.Name == "web-b" && !json.Valid(s.Update) || s.Name == "web-old" && string(s.Update) != "null" {
			t.Errorf("%s update %s", s.Name, s.Update)
		}
	}
	if code, _ := viewer.do("GET", "/agent-updates", nil); code != 403 {
		t.Errorf("viewer read rollout settings: %d", code)
	}
	if code, _ := viewer.do("PUT", "/agent-updates/rollout", map[string]any{"target_version": "", "max_parallel": 1}); code != 403 {
		t.Errorf("viewer changed the rollout: %d", code)
	}
}
