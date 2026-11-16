// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package rollout

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/internal/agent/update"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/db/dbtest"
)

func TestDecide(t *testing.T) {
	target := Target{Version: "0.2.0", Canary: 1, MaxParallel: 2}
	old := Agent{ID: 2, Version: "0.1.0", Capable: true}
	canaryDone := Fleet{CanaryVersion: "0.2.0"}
	for name, c := range map[string]struct {
		t    Target
		a    Agent
		f    Fleet
		want Decision
	}{
		"no rollout":             {Target{}, old, canaryDone, None},
		"canary goes first":      {target, Agent{ID: 1, Version: "0.1.0", Capable: true}, Fleet{CanaryVersion: "0.1.0"}, Claim},
		"others wait on canary":  {target, old, Fleet{CanaryVersion: "0.1.0"}, None},
		"canary silent":          {target, old, Fleet{}, None},
		"after the canary":       {target, old, canaryDone, Claim},
		"canary ahead is fine":   {target, old, Fleet{CanaryVersion: "0.3.0"}, Claim},
		"no canary":              {Target{Version: "0.2.0", MaxParallel: 2}, old, Fleet{}, Claim},
		"slots full":             {target, old, Fleet{CanaryVersion: "0.2.0", InFlight: 2}, None},
		"holds a slot":           {target, Agent{ID: 2, Version: "0.1.0", Capable: true, HoldsSlot: true}, Fleet{CanaryVersion: "0.2.0", InFlight: 5}, Offer},
		"already there":          {target, Agent{ID: 2, Version: "0.2.0", Capable: true}, canaryDone, None},
		"newer agent":            {target, Agent{ID: 2, Version: "0.3.0", Capable: true}, canaryDone, None},
		"dev build":              {target, Agent{ID: 2, Version: "dev", Capable: true}, canaryDone, None},
		"old agent":              {target, Agent{ID: 2, Version: "0.1.0"}, canaryDone, None},
		"failed here":            {target, Agent{ID: 2, Version: "0.1.0", Capable: true, FailedTarget: true}, canaryDone, None},
		"paused":                 {Target{Version: "0.2.0", MaxParallel: 2, Paused: true}, Agent{ID: 2, Version: "0.1.0", Capable: true, HoldsSlot: true}, canaryDone, None},
		"max_parallel 0 means 1": {Target{Version: "0.2.0"}, old, Fleet{InFlight: 1}, None},
	} {
		if got, why := Decide(c.t, c.a, c.f); got != c.want {
			t.Errorf("%s: %v (%s), want %v", name, got, why, c.want)
		}
	}
}

func TestPhase(t *testing.T) {
	now := time.Now()
	recent, stale := now.Add(-time.Minute), now.Add(-time.Hour)
	all := func(string) bool { return true }
	for _, c := range []struct {
		s    ServerState
		want string
	}{
		{ServerState{AgentVersion: "0.2.0", UpdateState: StateInstalled}, PhaseDone},
		{ServerState{AgentVersion: "0.1.0"}, PhaseManual},
		{ServerState{AgentVersion: "0.1.0", Arch: "amd64", UpdateState: StateRolledBack, UpdateVersion: "0.2.0"}, PhaseFailed},
		{ServerState{AgentVersion: "0.1.0", Arch: "amd64", UpdateState: StateFailed, UpdateVersion: "0.1.5"}, PhaseWaiting}, // an older release failed
		{ServerState{AgentVersion: "0.1.0", UpdateState: StateIdle}, PhaseNoBuild},
		{ServerState{AgentVersion: "0.1.0", Arch: "amd64", UpdateState: StateStaged, OfferedVersion: "0.2.0", OfferedAt: &recent}, PhaseUpdating},
		{ServerState{AgentVersion: "0.1.0", Arch: "amd64", UpdateState: StateIdle, OfferedVersion: "0.2.0", OfferedAt: &stale}, PhaseWaiting},
	} {
		if got := Phase("0.2.0", c.s, all, now); got != c.want {
			t.Errorf("%+v: %s, want %s", c.s, got, c.want)
		}
	}
	if Phase("", ServerState{}, all, now) != PhaseNone {
		t.Error("no target")
	}
}

func TestGOARCH(t *testing.T) {
	for in, want := range map[string]string{"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64", "armv7l": "", "": ""} {
		if got := GOARCH(in); got != want {
			t.Errorf("GOARCH(%q) = %q", in, got)
		}
	}
}

// ---- with the database ----

type fleetHarness struct {
	t    *testing.T
	ctx  context.Context
	svc  *Service
	q    *db.Queries
	now  time.Time
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	dist string
}

func newFleet(t *testing.T) *fleetHarness {
	pool := dbtest.New(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	h := &fleetHarness{t: t, ctx: t.Context(), q: db.New(pool), now: time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC), pub: pub, priv: priv, dist: t.TempDir()}
	h.svc = New(pool, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.svc.now = func() time.Time { return h.now }
	return h
}

// server adds an enrolled server on the given arch and agent version.
func (h *fleetHarness) server(name, machine, version string) int64 {
	h.t.Helper()
	id, err := h.q.CreateServer(h.ctx, name)
	if err != nil {
		h.t.Fatal(err)
	}
	host, _ := json.Marshal(map[string]string{"hostname": name, "arch": machine})
	if _, err := h.q.UpdateServerHost(h.ctx, db.UpdateServerHostParams{ID: id, Host: host, HostAt: &h.now, Hostname: name}); err != nil {
		h.t.Fatal(err)
	}
	if err := h.q.TouchServer(h.ctx, db.TouchServerParams{ID: id, SeenAt: &h.now, AgentVersion: version}); err != nil {
		h.t.Fatal(err)
	}
	return id
}

// release signs and adds a fake binary for each arch.
func (h *fleetHarness) release(version string, arches ...string) {
	h.t.Helper()
	dir := h.t.TempDir()
	var bins []string
	for _, arch := range arches {
		bin := filepath.Join(dir, "copan-agent-linux-"+arch)
		data := []byte("binary " + version + " " + arch)
		os.WriteFile(bin, data, 0o755)
		sum := sha256.Sum256(data)
		m, _ := json.Marshal(update.Manifest{Version: version, Arch: arch, SHA256: update.HashHex(sum[:]), Size: int64(len(data))})
		os.WriteFile(bin+update.ManifestSuffix, m, 0o644)
		os.WriteFile(bin+update.SignatureSuffix, []byte(base64.StdEncoding.EncodeToString(update.Sign(h.priv, m))), 0o644)
		bins = append(bins, bin)
	}
	if _, err := AddRelease(h.ctx, h.svc.pool, AddOptions{DownloadDir: h.dist, Keys: []ed25519.PublicKey{h.pub}}, bins); err != nil {
		h.t.Fatal(err)
	}
}

func (h *fleetHarness) rollout(target string, canary int64, maxParallel int32) {
	h.t.Helper()
	p := db.SetRolloutParams{TargetVersion: target, MaxParallel: maxParallel, StartedAt: &h.now}
	if canary != 0 {
		p.CanaryServerID.Int64, p.CanaryServerID.Valid = canary, true
	}
	if err := h.q.SetRollout(h.ctx, p); err != nil {
		h.t.Fatal(err)
	}
}

var idle = &agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_IDLE}

// report is one agent Report as ingest passes it on; it returns the offered version.
func (h *fleetHarness) report(id int64, version string, st *agentv1.UpdateStatus) string {
	h.t.Helper()
	if err := h.q.TouchServer(h.ctx, db.TouchServerParams{ID: id, SeenAt: &h.now, AgentVersion: version}); err != nil {
		h.t.Fatal(err)
	}
	u, err := h.svc.Report(h.ctx, id, version, st)
	if err != nil {
		h.t.Fatal(err)
	}
	if u == nil {
		return ""
	}
	if !strings.HasPrefix(u.GetUrl(), "/download/"+u.GetVersion()+"/copan-agent-linux-") || len(u.GetSignature()) != ed25519.SignatureSize {
		h.t.Errorf("offer %v", u)
	}
	// What the agent will check: the relayed manifest still verifies.
	if _, err := update.Verify([]ed25519.PublicKey{h.pub}, u.GetManifest(), u.GetSignature()); err != nil {
		h.t.Errorf("relayed manifest: %v", err)
	}
	return u.GetVersion()
}

func TestRolloutCanaryAndParallelism(t *testing.T) {
	h := newFleet(t)
	canary := h.server("canary", "x86_64", "0.1.0")
	a := h.server("a", "x86_64", "0.1.0")
	b := h.server("b", "aarch64", "0.1.0")
	c := h.server("c", "x86_64", "0.1.0")
	legacy := h.server("legacy", "x86_64", "0.0.9") // no UpdateStatus: can't self-update
	ahead := h.server("ahead", "x86_64", "0.3.0")
	h.release("0.2.0", "amd64", "arm64")

	if v := h.report(a, "0.1.0", idle); v != "" {
		t.Fatal("offered without a rollout")
	}
	h.rollout("0.2.0", canary, 2)

	if v := h.report(a, "0.1.0", idle); v != "" {
		t.Error("offered before the canary updated")
	}
	if v := h.report(canary, "0.1.0", idle); v != "0.2.0" {
		t.Fatalf("canary offered %q", v)
	}
	if v := h.report(canary, "0.1.0", &agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_STAGED, Version: "0.2.0"}); v != "0.2.0" {
		t.Error("an updating server must keep getting the offer")
	}
	if v := h.report(a, "0.1.0", idle); v != "" {
		t.Error("offered while the canary is still updating")
	}
	h.now = h.now.Add(2 * time.Minute)
	if v := h.report(canary, "0.2.0", &agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_INSTALLED, Version: "0.2.0"}); v != "" {
		t.Error("offered to an updated agent")
	}

	// Canary done: two at a time.
	if h.report(a, "0.1.0", idle) != "0.2.0" || h.report(b, "0.1.0", idle) != "0.2.0" {
		t.Fatal("a and b should get slots")
	}
	if v := h.report(c, "0.1.0", idle); v != "" {
		t.Error("third server offered with max_parallel 2")
	}
	if v := h.report(legacy, "0.0.9", nil); v != "" {
		t.Error("offered to an agent that can't update itself")
	}
	if v := h.report(ahead, "0.3.0", idle); v != "" {
		t.Error("offered a downgrade")
	}
	if st, _ := h.q.ServerUpdateInfo(h.ctx, b); st.UpdateOfferedVersion != "0.2.0" {
		t.Errorf("b slot %+v", st)
	}

	// a finishes: its slot frees up for c.
	h.report(a, "0.2.0", &agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_INSTALLED, Version: "0.2.0"})
	if v := h.report(c, "0.1.0", idle); v != "0.2.0" {
		t.Error("c not offered after a finished")
	}

	// b went silent: after SlotTTL its slot expires.
	h.now = h.now.Add(SlotTTL + time.Minute)
	d := h.server("d", "x86_64", "0.1.0")
	h.report(c, "0.2.0", &agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_INSTALLED, Version: "0.2.0"})
	if v := h.report(d, "0.1.0", idle); v != "0.2.0" {
		t.Error("an expired slot must not block the rollout")
	}
}

func TestRolloutPausesOnFailure(t *testing.T) {
	h := newFleet(t)
	a := h.server("a", "x86_64", "0.1.0")
	b := h.server("b", "x86_64", "0.1.0")
	h.release("0.2.0", "amd64")
	h.rollout("0.2.0", 0, 5)

	if h.report(a, "0.1.0", idle) != "0.2.0" {
		t.Fatal("a not offered")
	}
	rolledBack := &agentv1.UpdateStatus{State: agentv1.UpdateState_UPDATE_STATE_ROLLED_BACK, Version: "0.2.0", Error: "copan-agent 0.2.0 did not report to the server within 5m0s"}
	if v := h.report(a, "0.1.0", rolledBack); v != "" {
		t.Error("re-offered after a rollback")
	}
	ro, _ := h.q.GetRollout(h.ctx)
	if !ro.Paused || !strings.Contains(ro.PauseReason, "a: rolled back 0.2.0") {
		t.Errorf("rollout %+v", ro)
	}
	if v := h.report(b, "0.1.0", idle); v != "" {
		t.Error("offered while paused")
	}
	info, _ := h.q.ServerUpdateInfo(h.ctx, a)
	if info.UpdateState != StateRolledBack || info.UpdateVersion != "0.2.0" {
		t.Errorf("stored status %+v", info)
	}

	// Resumed by an admin: b goes ahead, a stays out.
	h.rollout("0.2.0", 0, 5)
	if v := h.report(b, "0.1.0", idle); v != "0.2.0" {
		t.Error("b not offered after resume")
	}
	if v := h.report(a, "0.1.0", rolledBack); v != "" {
		t.Error("a offered again after resume")
	}
}

func TestRolloutNeedsABuildForTheArch(t *testing.T) {
	h := newFleet(t)
	arm := h.server("arm", "aarch64", "0.1.0")
	unknown := h.server("unknown", "riscv64", "0.1.0")
	h.release("0.2.0", "amd64")
	h.rollout("0.2.0", 0, 5)
	if h.report(arm, "0.1.0", idle) != "" || h.report(unknown, "0.1.0", idle) != "" {
		t.Error("offered without a build for the architecture")
	}
}

func TestAddRelease(t *testing.T) {
	h := newFleet(t)
	h.release("0.2.0", "amd64")
	if b, err := os.ReadFile(filepath.Join(h.dist, "0.2.0", "copan-agent-linux-amd64")); err != nil || string(b) != "binary 0.2.0 amd64" {
		t.Errorf("published binary: %q %v", b, err)
	}
	if b, _ := os.ReadFile(filepath.Join(h.dist, "0.2.0", "copan-agent-linux-amd64.sha256")); !strings.HasSuffix(string(b), "  copan-agent-linux-amd64\n") {
		t.Errorf("sha256 file %q", b)
	}
	h.release("0.2.0", "amd64") // same again: fine

	// Another binary under the same version is refused.
	dir := t.TempDir()
	bin := filepath.Join(dir, "copan-agent-linux-amd64")
	data := []byte("other")
	os.WriteFile(bin, data, 0o755)
	sum := sha256.Sum256(data)
	m, _ := json.Marshal(update.Manifest{Version: "0.2.0", Arch: "amd64", SHA256: update.HashHex(sum[:]), Size: 5})
	os.WriteFile(bin+update.ManifestSuffix, m, 0o644)
	os.WriteFile(bin+update.SignatureSuffix, []byte(base64.StdEncoding.EncodeToString(update.Sign(h.priv, m))), 0o644)
	if _, err := AddRelease(h.ctx, h.svc.pool, AddOptions{DownloadDir: h.dist, Keys: []ed25519.PublicKey{h.pub}}, []string{bin}); err == nil {
		t.Error("replaced a published release")
	}

	// Signed with another key: refused before anything is published.
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	m, _ = json.Marshal(update.Manifest{Version: "0.3.0", Arch: "amd64", SHA256: update.HashHex(sum[:]), Size: 5})
	os.WriteFile(bin+update.ManifestSuffix, m, 0o644)
	os.WriteFile(bin+update.SignatureSuffix, []byte(base64.StdEncoding.EncodeToString(update.Sign(stranger, m))), 0o644)
	if _, err := AddRelease(h.ctx, h.svc.pool, AddOptions{DownloadDir: h.dist, Keys: []ed25519.PublicKey{h.pub}}, []string{bin}); err == nil {
		t.Error("accepted a release signed with an unknown key")
	}
	if _, err := os.Stat(filepath.Join(h.dist, "0.3.0")); err == nil {
		t.Error("published an unverified release")
	}
}
