// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package rollout decides which agents are offered the fleet's target agent
// version: the canary first, then at most max_parallel servers at a time,
// only agents that report an older version and can update themselves, and
// it pauses by itself when an update fails.
//
// The server never makes or changes a release: it relays the manifest and
// signature made offline (copan-release sign), and the agents verify them
// against their compiled-in keys.
package rollout

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/internal/agent/update"
	"github.com/copanhq/copan/internal/server/db"
)

// SlotTTL: a server that was offered the target and hasn't reported it,
// nor a failure, gives its slot back after this long (it went offline,
// or its installer isn't set up), so it can't stall the rollout.
const SlotTTL = 30 * time.Minute

// States as stored in servers.update_state.
const (
	StateIdle        = "idle"
	StateDownloading = "downloading"
	StateStaged      = "staged"
	StateInstalled   = "installed"
	StateFailed      = "failed"
	StateRolledBack  = "rolled_back"
)

// StateName maps the agent's enum to the stored name; "" for unknown values.
func StateName(s agentv1.UpdateState) string {
	switch s {
	case agentv1.UpdateState_UPDATE_STATE_IDLE:
		return StateIdle
	case agentv1.UpdateState_UPDATE_STATE_DOWNLOADING:
		return StateDownloading
	case agentv1.UpdateState_UPDATE_STATE_STAGED:
		return StateStaged
	case agentv1.UpdateState_UPDATE_STATE_INSTALLED:
		return StateInstalled
	case agentv1.UpdateState_UPDATE_STATE_FAILED:
		return StateFailed
	case agentv1.UpdateState_UPDATE_STATE_ROLLED_BACK:
		return StateRolledBack
	}
	return ""
}

func isFailure(state string) bool { return state == StateFailed || state == StateRolledBack }

// GOARCH maps the host's `uname -m` (Host.arch) to the release architecture.
func GOARCH(machine string) string {
	switch strings.ToLower(machine) {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	}
	return ""
}

// DownloadPath is where Downloads serves a release binary; the agent
// resolves it against its server_url.
func DownloadPath(version, arch string) string {
	return "/download/" + version + "/copan-agent-linux-" + arch
}

// ---- the decision ----

type Target struct {
	Version     string // "" = no rollout
	Canary      int64  // server id; 0 = none
	MaxParallel int
	Paused      bool
}

type Agent struct {
	ID      int64
	Version string // what it reports now
	// Capable: it sent an UpdateStatus (has release keys); older agents
	// are upgraded by hand with install.sh.
	Capable bool
	// FailedTarget: its last update of the target failed or was rolled back.
	FailedTarget bool
	// HoldsSlot: it was offered the target less than SlotTTL ago.
	HoldsSlot bool
}

type Fleet struct {
	CanaryVersion string // agent_version of the canary server
	InFlight      int    // other servers holding a slot
}

type Decision int

const (
	None  Decision = iota
	Offer          // offer again; the server already holds a slot
	Claim          // take a new slot, then offer
)

// Decide is the rollout policy, without the database.
func Decide(t Target, a Agent, f Fleet) (Decision, string) {
	switch {
	case t.Version == "":
		return None, "no rollout"
	case !a.Capable:
		return None, "agent can't update itself"
	case !update.Newer(t.Version, a.Version):
		return None, "already on " + a.Version
	case a.FailedTarget:
		return None, "update to " + t.Version + " failed on this server"
	case t.Paused:
		return None, "rollout paused"
	case a.HoldsSlot:
		return Offer, "updating"
	case t.Canary != 0 && a.ID != t.Canary && !canaryDone(t.Version, f.CanaryVersion):
		return None, "waiting for the canary"
	case f.InFlight >= max(t.MaxParallel, 1):
		return None, fmt.Sprintf("%d servers updating", f.InFlight)
	}
	return Claim, "starting"
}

// canaryDone: the canary runs the target or newer. Unknown (never reported,
// unparsable) is not done.
func canaryDone(target, canary string) bool {
	return update.ValidVersion(canary) && !update.Newer(target, canary)
}

// ---- the service ----

type Service struct {
	pool *pgxpool.Pool
	log  *slog.Logger
	now  func() time.Time
}

func New(pool *pgxpool.Pool, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{pool: pool, log: log, now: time.Now}
}

// Report records an agent's update status and returns the update to offer
// it, or nil. Called by ingest after each stored Report; agentVersion is
// what the agent reported in it.
func (s *Service) Report(ctx context.Context, serverID int64, agentVersion string, st *agentv1.UpdateStatus) (*agentv1.AgentUpdate, error) {
	q := db.New(s.pool)
	now := s.now()
	info, err := q.ServerUpdateInfo(ctx, serverID)
	if err != nil {
		return nil, err
	}
	ro, err := q.GetRollout(ctx)
	if err != nil {
		return nil, err
	}

	state, version := info.UpdateState, info.UpdateVersion
	if st != nil {
		state, version = StateName(st.GetState()), st.GetVersion()
		if state != info.UpdateState || version != info.UpdateVersion || st.GetError() != "" {
			var changed *time.Time
			if st.GetChangedAt() != nil {
				t := st.GetChangedAt().AsTime()
				changed = &t
			}
			if err := q.SetServerUpdateStatus(ctx, db.SetServerUpdateStatusParams{
				ID: serverID, State: state, Version: version, Error: truncate(st.GetError(), 1000), ChangedAt: changed,
			}); err != nil {
				return nil, err
			}
		}
		if isFailure(state) && version == ro.TargetVersion && ro.TargetVersion != "" {
			reason := fmt.Sprintf("%s: %s %s: %s", info.Name, strings.ReplaceAll(state, "_", " "), version, truncate(st.GetError(), 300))
			if n, err := q.PauseRollout(ctx, db.PauseRolloutParams{TargetVersion: version, PauseReason: reason}); err != nil {
				return nil, err
			} else if n > 0 {
				s.log.Warn("agent update failed; rollout paused", "server_id", serverID, "server", info.Name, "version", version, "state", state, "err", st.GetError())
			}
		}
	}
	if ro.TargetVersion == "" || ro.Paused {
		return nil, nil
	}

	arch := GOARCH(info.Arch)
	if arch == "" {
		return nil, nil // no host snapshot yet, or an architecture we don't build
	}
	rel, err := q.GetAgentRelease(ctx, db.GetAgentReleaseParams{Version: ro.TargetVersion, Arch: arch})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil // e.g. no arm64 build of this release
	}
	if err != nil {
		return nil, err
	}

	agent := Agent{
		ID: serverID, Version: agentVersion, Capable: st != nil,
		FailedTarget: isFailure(state) && version == ro.TargetVersion,
		HoldsSlot:    info.UpdateOfferedVersion == ro.TargetVersion && info.UpdateOfferedAt != nil && now.Sub(*info.UpdateOfferedAt) < SlotTTL,
	}
	fleet := func(q *db.Queries, ro db.AgentRollout) (Target, Fleet, error) {
		t := Target{Version: ro.TargetVersion, MaxParallel: int(ro.MaxParallel), Paused: ro.Paused}
		var f Fleet
		if ro.CanaryServerID.Valid {
			t.Canary = ro.CanaryServerID.Int64
			if t.Canary != serverID {
				v, err := q.ServerAgentVersion(ctx, t.Canary)
				if err != nil && !errors.Is(err, pgx.ErrNoRows) {
					return t, f, err
				}
				f.CanaryVersion = v
			}
		}
		since := now.Add(-SlotTTL)
		n, err := q.CountUpdatesInFlight(ctx, db.CountUpdatesInFlightParams{ExcludeID: serverID, TargetVersion: t.Version, Since: &since})
		f.InFlight = int(n)
		return t, f, err
	}

	t, f, err := fleet(q, ro)
	if err != nil {
		return nil, err
	}
	d, _ := Decide(t, agent, f)
	if d == Claim {
		// Claim under the rollout row lock, re-deciding with fresh counts.
		err = db.InTx(ctx, s.pool, func(q *db.Queries, _ pgx.Tx) error {
			ro, err := q.LockRollout(ctx)
			if err != nil {
				return err
			}
			t, f, err := fleet(q, ro)
			if err != nil {
				return err
			}
			if d, _ = Decide(t, agent, f); d != Claim {
				return nil
			}
			return q.ClaimUpdate(ctx, db.ClaimUpdateParams{ID: serverID, Version: t.Version, OfferedAt: &now})
		})
		if err != nil {
			return nil, err
		}
		if d == Claim {
			s.log.Info("offering agent update", "server_id", serverID, "server", info.Name, "from", agentVersion, "to", t.Version)
		}
	}
	if d == None {
		return nil, nil
	}
	return &agentv1.AgentUpdate{
		Version:   rel.Version,
		Url:       DownloadPath(rel.Version, rel.Arch),
		Manifest:  rel.Manifest,
		Signature: rel.Signature,
	}, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// Phases of a server in the rollout, for the dashboard.
const (
	PhaseNone     = ""         // no rollout
	PhaseDone     = "done"     // runs the target (or newer)
	PhaseManual   = "manual"   // can't update itself: upgrade with install.sh
	PhaseNoBuild  = "no_build" // no release for its architecture
	PhaseFailed   = "failed"   // failed or rolled back on this server
	PhaseUpdating = "updating" // holds a slot
	PhaseWaiting  = "waiting"  // next in line (canary, a free slot, or resume)
)

// ServerState is what Phase needs to know about a server.
type ServerState struct {
	AgentVersion   string
	Arch           string // GOARCH
	UpdateState    string
	UpdateVersion  string
	OfferedVersion string
	OfferedAt      *time.Time
}

// Phase is where a server stands in the rollout to target.
func Phase(target string, s ServerState, hasBuild func(arch string) bool, now time.Time) string {
	switch {
	case target == "":
		return PhaseNone
	case !update.Newer(target, s.AgentVersion):
		return PhaseDone
	case s.UpdateState == "":
		return PhaseManual
	case isFailure(s.UpdateState) && s.UpdateVersion == target:
		return PhaseFailed
	case s.Arch == "" || !hasBuild(s.Arch):
		return PhaseNoBuild
	case s.OfferedVersion == target && s.OfferedAt != nil && now.Sub(*s.OfferedAt) < SlotTTL:
		return PhaseUpdating
	}
	return PhaseWaiting
}
