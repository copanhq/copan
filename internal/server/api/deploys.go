// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/copanhq/copan/internal/server/db"
)

// pkgChange is one package in a deploy. From is the version before the
// deploy (empty if added), To the version after it (empty if removed). Flags
// are the package's on the site after the deploy, or before it if removed.
type pkgChange struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	From      string `json:"from,omitempty"`
	To        string `json:"to,omitempty"`
	Direct    bool   `json:"direct"`
	Dev       bool   `json:"dev"`
}

type deployView struct {
	ID         int64       `json:"id"`
	DetectedAt time.Time   `json:"detected_at"`
	OldHash    string      `json:"old_hash"`
	NewHash    string      `json:"new_hash"`
	Bumped     []pkgChange `json:"bumped"`
	Added      []pkgChange `json:"added"`
	Removed    []pkgChange `json:"removed"`
}

const (
	deploysPage    = 20
	deploysPageMax = 100
)

// siteDeploys: GET /sites/{id}/deploys?limit=&before=<deploy id>, newest
// first. next_before is the cursor for the following page, null at the end.
func (a *API) siteDeploys(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	limit, before := deploysPage, int64(0)
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > deploysPageMax {
			writeError(w, http.StatusBadRequest, "limit must be 1-"+strconv.Itoa(deploysPageMax))
			return
		}
		limit = n
	}
	if v := r.URL.Query().Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "bad before")
			return
		}
		before = n
	}
	if _, ok := a.see(w, r, func(v view) bool { return v.Has(id) }); !ok {
		return
	}
	ctx := r.Context()
	if _, err := a.q.GetSite(ctx, id); err != nil {
		a.fail(w, r, err)
		return
	}
	rows, err := a.q.SiteDeploys(ctx, db.SiteDeploysParams{SiteID: id, BeforeID: before, Lim: int32(limit + 1)})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var next *int64
	if len(rows) > limit {
		rows = rows[:limit]
		next = &rows[limit-1].ID
	}
	ids := make([]int64, len(rows))
	for i, d := range rows {
		ids[i] = d.ID
	}
	changes, err := a.q.DeployChangesFor(ctx, ids)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	byDeploy := map[int64][]db.DeployChangesForRow{}
	for _, c := range changes {
		byDeploy[c.DeployID] = append(byDeploy[c.DeployID], c)
	}
	out := make([]deployView, len(rows))
	for i, d := range rows {
		out[i] = deployView{ID: d.ID, DetectedAt: d.DetectedAt, OldHash: d.OldHash, NewHash: d.NewHash}
		out[i].Bumped, out[i].Added, out[i].Removed = pairChanges(byDeploy[d.ID])
	}
	writeJSON(w, http.StatusOK, map[string]any{"deploys": out, "next_before": next})
}

// pairChanges turns one deploy's rows into bumps, additions and removals. A
// package name with exactly one removed and one added version is a bump.
// Several versions of one name (npm installs them side by side) are left as
// they are: which old version became which new one is a guess.
func pairChanges(rows []db.DeployChangesForRow) (bumped, added, removed []pkgChange) {
	bumped, added, removed = []pkgChange{}, []pkgChange{}, []pkgChange{}
	type key struct{ eco, name string }
	var order []key
	byKey := map[key][]db.DeployChangesForRow{}
	for _, r := range rows {
		k := key{r.Ecosystem, r.Name}
		if _, ok := byKey[k]; !ok {
			order = append(order, k)
		}
		byKey[k] = append(byKey[k], r)
	}
	for _, k := range order {
		var rm, ad []db.DeployChangesForRow
		for _, r := range byKey[k] {
			if r.Change == "removed" {
				rm = append(rm, r)
			} else {
				ad = append(ad, r)
			}
		}
		if len(rm) == 1 && len(ad) == 1 {
			bumped = append(bumped, pkgChange{k.eco, k.name, rm[0].Version, ad[0].Version, ad[0].Direct, ad[0].Dev})
			continue
		}
		for _, r := range rm {
			removed = append(removed, pkgChange{Ecosystem: k.eco, Name: k.name, From: r.Version, Direct: r.Direct, Dev: r.Dev})
		}
		for _, r := range ad {
			added = append(added, pkgChange{Ecosystem: k.eco, Name: k.name, To: r.Version, Direct: r.Direct, Dev: r.Dev})
		}
	}
	return bumped, added, removed
}
