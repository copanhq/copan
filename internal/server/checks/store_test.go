// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package checks

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/db/dbtest"
)

// TestStoreDNS: the first complete DNS snapshot becomes the approved
// baseline, later ones don't replace it, and a run that couldn't ask keeps
// the last records.
func TestStoreDNS(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	q := db.New(pool)
	if err := q.UpsertCheckTargets(ctx, db.UpsertCheckTargetsParams{Targets: []string{"shop.example.com"}, Types: []string{TypeDNS}}); err != nil {
		t.Fatal(err)
	}
	get := func() db.Check {
		cs, err := q.ListActiveChecks(ctx)
		if err != nil || len(cs) != 1 {
			t.Fatalf("checks = %v, %v", cs, err)
		}
		return cs[0]
	}
	baseline := func() DNSRecords {
		var raw []byte
		if err := pool.QueryRow(ctx, `SELECT records FROM dns_baselines`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var r DNSRecords
		json.Unmarshal(raw, &r)
		return r
	}
	at := time.Now()

	// Couldn't ask: no baseline from nothing.
	if err := Store(ctx, q, get(), Result{Status: StatusUnknown, Message: "timeout"}, at); err != nil {
		t.Fatal(err)
	}
	var n int
	pool.QueryRow(ctx, `SELECT count(*) FROM dns_baselines`).Scan(&n)
	if n != 0 {
		t.Fatal("baseline from an unknown result")
	}

	first := DNSRecords{RecA: {"203.0.113.10"}}
	Store(ctx, q, get(), Result{Status: StatusOK, Detail: map[string]any{"records": first}}, at)
	Store(ctx, q, get(), Result{Status: StatusOK, Detail: map[string]any{"records": DNSRecords{RecA: {"198.51.100.1"}}}}, at)
	if b := baseline(); len(DiffDNS(first, b, false)) != 0 {
		t.Errorf("baseline = %v, want the first snapshot", b)
	}

	Store(ctx, q, get(), Result{Status: StatusUnknown, Message: "timeout"}, at)
	var d struct{ Records DNSRecords }
	c := get()
	json.Unmarshal(c.Detail, &d)
	if c.Status != StatusUnknown || len(d.Records[RecA]) != 1 || d.Records[RecA][0] != "198.51.100.1" {
		t.Errorf("after unknown: %s %s", c.Status, c.Detail)
	}
}

// TestStoreSSLUnknown: an SSL run that couldn't connect keeps the last
// certificate, so the expiry alert keeps judging it instead of resolving.
func TestStoreSSLUnknown(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	q := db.New(pool)
	if err := q.UpsertCheckTargets(ctx, db.UpsertCheckTargetsParams{Targets: []string{"shop.example.com"}, Types: []string{TypeSSL}}); err != nil {
		t.Fatal(err)
	}
	get := func() db.Check {
		cs, err := q.ListActiveChecks(ctx)
		if err != nil || len(cs) != 1 {
			t.Fatalf("checks = %v, %v", cs, err)
		}
		return cs[0]
	}
	at := time.Now()
	notAfter := at.Add(10 * 24 * time.Hour).UTC().Format(time.RFC3339)
	if err := Store(ctx, q, get(), Result{Status: StatusWarn, Message: "certificate expires", Detail: map[string]any{"not_after": notAfter}}, at); err != nil {
		t.Fatal(err)
	}
	if err := Store(ctx, q, get(), Result{Status: StatusUnknown, Message: "can't connect: timeout", Detail: map[string]any{"error": "i/o timeout"}}, at); err != nil {
		t.Fatal(err)
	}
	var d struct {
		NotAfter string `json:"not_after"`
	}
	c := get()
	json.Unmarshal(c.Detail, &d)
	if c.Status != StatusUnknown || c.Message != "can't connect: timeout" || d.NotAfter != notAfter {
		t.Errorf("after unknown: %s %q %s", c.Status, c.Message, c.Detail)
	}
}
