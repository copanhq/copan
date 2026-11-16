// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/copanhq/copan/internal/agent/update"
	"github.com/copanhq/copan/internal/server/auth"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/rollout"
)

// agentUpdateStatus is what the agent last said about its self-update.
type agentUpdateStatus struct {
	State     string     `json:"state"` // idle | downloading | staged | installed | failed | rolled_back
	Version   string     `json:"version"`
	Error     string     `json:"error"`
	ChangedAt *time.Time `json:"changed_at"`
}

func updateStatus(state, version, msg string, at *time.Time) *agentUpdateStatus {
	if state == "" {
		return nil
	}
	return &agentUpdateStatus{State: state, Version: version, Error: msg, ChangedAt: at}
}

type releaseView struct {
	Version   string    `json:"version"`
	Arches    []string  `json:"arches"`
	CreatedAt time.Time `json:"created_at"`
}

type rolloutView struct {
	TargetVersion  string     `json:"target_version"`
	CanaryServerID *int64     `json:"canary_server_id"`
	MaxParallel    int32      `json:"max_parallel"`
	Paused         bool       `json:"paused"`
	PauseReason    string     `json:"pause_reason"`
	StartedAt      *time.Time `json:"started_at"`
}

type rolloutServer struct {
	ID           int64              `json:"id"`
	Name         string             `json:"name"`
	AgentVersion string             `json:"agent_version"`
	Arch         string             `json:"arch"`
	LastSeenAt   *time.Time         `json:"last_seen_at"`
	Update       *agentUpdateStatus `json:"update"`
	Phase        string             `json:"phase"` // rollout.Phase*
}

func (a *API) agentUpdates(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rels, err := a.q.ListAgentReleases(ctx)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	ro, err := a.q.GetRollout(ctx)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	srvs, err := a.q.RolloutServers(ctx)
	if err != nil {
		a.fail(w, r, err)
		return
	}

	releases := []releaseView{}
	byVersion := map[string]int{}
	for _, rel := range rels {
		i, ok := byVersion[rel.Version]
		if !ok {
			i = len(releases)
			byVersion[rel.Version] = i
			releases = append(releases, releaseView{Version: rel.Version, CreatedAt: rel.CreatedAt})
		}
		releases[i].Arches = append(releases[i].Arches, rel.Arch)
	}
	slices.SortStableFunc(releases, func(x, y releaseView) int {
		c, err := update.Compare(y.Version, x.Version) // newest first
		if err != nil {
			return 0
		}
		return c
	})
	var targetArches []string
	if i, ok := byVersion[ro.TargetVersion]; ok {
		targetArches = releases[i].Arches
	}

	now := a.Now()
	servers := make([]rolloutServer, 0, len(srvs))
	counts := map[string]int{}
	for _, s := range srvs {
		if !s.Enrolled {
			continue
		}
		arch := rollout.GOARCH(s.Arch)
		phase := rollout.Phase(ro.TargetVersion, rollout.ServerState{
			AgentVersion: s.AgentVersion, Arch: arch, UpdateState: s.UpdateState, UpdateVersion: s.UpdateVersion,
			OfferedVersion: s.UpdateOfferedVersion, OfferedAt: s.UpdateOfferedAt,
		}, func(arch string) bool { return slices.Contains(targetArches, arch) }, now)
		counts[phase]++
		servers = append(servers, rolloutServer{
			ID: s.ID, Name: s.Name, AgentVersion: s.AgentVersion, Arch: arch, LastSeenAt: s.LastSeenAt,
			Update: updateStatus(s.UpdateState, s.UpdateVersion, s.UpdateError, s.UpdateChangedAt), Phase: phase,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"releases": releases,
		"rollout":  viewRollout(ro),
		"servers":  servers,
		"counts":   counts,
	})
}

func viewRollout(ro db.AgentRollout) rolloutView {
	v := rolloutView{TargetVersion: ro.TargetVersion, MaxParallel: ro.MaxParallel, Paused: ro.Paused, PauseReason: ro.PauseReason, StartedAt: ro.StartedAt}
	if ro.CanaryServerID.Valid {
		v.CanaryServerID = &ro.CanaryServerID.Int64
	}
	return v
}

func (a *API) setRollout(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetVersion  string `json:"target_version"`
		CanaryServerID *int64 `json:"canary_server_id"`
		MaxParallel    int32  `json:"max_parallel"`
		Paused         bool   `json:"paused"`
	}
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	if req.MaxParallel < 1 || req.MaxParallel > 100 {
		writeError(w, http.StatusBadRequest, "max_parallel must be between 1 and 100")
		return
	}
	if req.TargetVersion != "" {
		rels, err := a.q.ListAgentReleases(ctx)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		if !slices.ContainsFunc(rels, func(x db.ListAgentReleasesRow) bool { return x.Version == req.TargetVersion }) {
			writeError(w, http.StatusBadRequest, "no such release: add it with `copan-server release add`")
			return
		}
	}
	canary := pgtype.Int8{}
	if req.CanaryServerID != nil {
		if _, err := a.q.GetServer(ctx, *req.CanaryServerID); errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusBadRequest, "no such canary server")
			return
		} else if err != nil {
			a.fail(w, r, err)
			return
		}
		canary = pgInt8(*req.CanaryServerID)
	}

	err := db.InTx(ctx, a.Pool, func(q *db.Queries, _ pgx.Tx) error {
		cur, err := q.LockRollout(ctx)
		if err != nil {
			return err
		}
		started, reason := cur.StartedAt, cur.PauseReason
		if req.TargetVersion != cur.TargetVersion {
			now := a.Now()
			started, reason = &now, ""
			if req.TargetVersion == "" {
				started = nil
			}
		}
		if !req.Paused {
			reason = "" // resumed: the failure was looked at
		}
		return q.SetRollout(ctx, db.SetRolloutParams{
			TargetVersion: req.TargetVersion, CanaryServerID: canary, MaxParallel: req.MaxParallel,
			Paused: req.Paused, PauseReason: reason, StartedAt: started,
		})
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	u, _ := auth.UserFrom(ctx)
	a.Log.Info("agent rollout changed", "target", req.TargetVersion, "canary", req.CanaryServerID, "max_parallel", req.MaxParallel, "paused", req.Paused, "by", u.Email)
	ro, err := a.q.GetRollout(ctx)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, viewRollout(ro))
}
