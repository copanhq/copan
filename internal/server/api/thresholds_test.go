// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"fmt"
	"testing"
)

func TestAlertThresholds(t *testing.T) {
	e := setup(t)
	var web int64
	e.pool.QueryRow(t.Context(), `INSERT INTO servers (name, token_hash) VALUES ('web-a', 'a') RETURNING id`).Scan(&web)
	admin := e.client().login("admin@example.com")

	type values struct {
		Warn     float64 `json:"warn"`
		Critical float64 `json:"critical"`
		Minutes  int     `json:"minutes"`
	}
	type row struct {
		ID         int64  `json:"id"`
		ServerID   *int64 `json:"server_id"`
		ServerName string `json:"server_name"`
		Metric     string `json:"metric"`
		values
	}
	var got struct {
		Metrics []struct {
			Metric   string `json:"metric"`
			Unit     string `json:"unit"`
			Windowed bool   `json:"windowed"`
			Default  values `json:"default"`
			Fleet    *row   `json:"fleet"`
		} `json:"metrics"`
		Overrides []row `json:"overrides"`
	}
	admin.get("/alert-thresholds", &got)
	if len(got.Metrics) != 4 || got.Metrics[0].Metric != "cpu" || got.Metrics[0].Default != (values{85, 95, 10}) || got.Metrics[0].Fleet != nil ||
		got.Metrics[2].Metric != "disk" || got.Metrics[2].Windowed || got.Metrics[3].Default != (values{0, 0, 5}) || len(got.Overrides) != 0 {
		t.Fatalf("built-in defaults: %+v", got)
	}

	for name, body := range map[string]map[string]any{
		"unknown metric":      {"metric": "swap", "server_id": nil, "warn": 1, "critical": 2, "minutes": 5},
		"over 100%":           {"metric": "cpu", "server_id": nil, "warn": 80, "critical": 120, "minutes": 5},
		"critical below warn": {"metric": "mem", "server_id": nil, "warn": 90, "critical": 80, "minutes": 5},
		"no minutes":          {"metric": "cpu", "server_id": nil, "warn": 80, "critical": 90, "minutes": 0},
		"no such server":      {"metric": "cpu", "server_id": web + 100, "warn": 80, "critical": 90, "minutes": 5},
	} {
		if code, b := admin.do("PUT", "/alert-thresholds", body); code != 400 {
			t.Errorf("%s: %d %s", name, code, b)
		}
	}

	put := func(body map[string]any) {
		t.Helper()
		if code, b := admin.do("PUT", "/alert-thresholds", body); code != 200 {
			t.Fatalf("PUT %v: %d %s", body, code, b)
		}
	}
	put(map[string]any{"metric": "net", "server_id": nil, "warn": 500, "critical": 900, "minutes": 10})
	put(map[string]any{"metric": "net", "server_id": nil, "warn": 600, "critical": 900, "minutes": 10}) // update, not a second row
	put(map[string]any{"metric": "disk", "server_id": web, "warn": 90, "critical": 97, "minutes": 30})  // minutes ignored for disk
	admin.get("/alert-thresholds", &got)
	if f := got.Metrics[3].Fleet; f == nil || f.values != (values{600, 900, 10}) || f.ServerID != nil {
		t.Errorf("fleet net: %+v", f)
	}
	if len(got.Overrides) != 1 || got.Overrides[0].ServerName != "web-a" || got.Overrides[0].values != (values{90, 97, 0}) {
		t.Errorf("overrides: %+v", got.Overrides)
	}

	// Reset and remove.
	if code, _ := admin.do("DELETE", fmt.Sprintf("/alert-thresholds/%d", got.Metrics[3].Fleet.ID), nil); code != 204 {
		t.Errorf("reset fleet net: %d", code)
	}
	if code, _ := admin.do("DELETE", fmt.Sprintf("/alert-thresholds/%d", got.Overrides[0].ID), nil); code != 204 {
		t.Errorf("remove override: %d", code)
	}
	if code, _ := admin.do("DELETE", "/alert-thresholds/999999", nil); code != 404 {
		t.Errorf("missing: %d", code)
	}
	admin.get("/alert-thresholds", &got)
	if got.Metrics[3].Fleet != nil || len(got.Overrides) != 0 {
		t.Errorf("after delete: %+v", got)
	}

	// Admins only.
	if code, _ := e.client().login("viewer@example.com").do("GET", "/alert-thresholds", nil); code != 403 {
		t.Errorf("viewer: %d", code)
	}
}

func TestSSLReminders(t *testing.T) {
	e := setup(t)
	admin := e.client().login("admin@example.com")
	type values struct {
		Days         []int `json:"days"`
		CriticalDays int   `json:"critical_days"`
	}
	var got struct {
		Default values  `json:"default"`
		Fleet   *values `json:"fleet"`
		MaxDays int     `json:"max_days"`
	}
	admin.get("/ssl-reminders", &got)
	if fmt.Sprint(got.Default.Days) != "[20 15 7 5 2 1]" || got.Default.CriticalDays != 5 || got.Fleet != nil || got.MaxDays != 365 {
		t.Fatalf("built-in default: %+v", got)
	}

	for name, body := range map[string]map[string]any{
		"none":      {"days": []int{}, "critical_days": 0},
		"zero":      {"days": []int{0, 5}, "critical_days": 0},
		"too far":   {"days": []int{400}, "critical_days": 0},
		"duplicate": {"days": []int{5, 5}, "critical_days": 0},
		"negative":  {"days": []int{5}, "critical_days": -1},
	} {
		if code, b := admin.do("PUT", "/ssl-reminders", body); code != 400 {
			t.Errorf("%s: %d %s", name, code, b)
		}
	}

	if code, b := admin.do("PUT", "/ssl-reminders", map[string]any{"days": []int{3, 30, 10}, "critical_days": 3}); code != 200 {
		t.Fatalf("PUT: %d %s", code, b)
	}
	admin.get("/ssl-reminders", &got)
	if got.Fleet == nil || fmt.Sprint(got.Fleet.Days) != "[30 10 3]" || got.Fleet.CriticalDays != 3 {
		t.Fatalf("after PUT: %+v", got.Fleet)
	}
	if code, b := admin.do("DELETE", "/ssl-reminders", nil); code != 204 {
		t.Fatalf("DELETE: %d %s", code, b)
	}
	got.Fleet = nil
	admin.get("/ssl-reminders", &got)
	if got.Fleet != nil {
		t.Errorf("after reset: %+v", got.Fleet)
	}
}
