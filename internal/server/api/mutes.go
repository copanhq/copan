// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/copanhq/copan/internal/server/auth"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/vulns"
)

// Justifications are VEX's not_affected reasons, plus risk_accepted (affected,
// and the risk is taken knowingly). Same list as the vuln_mutes CHECK.
var justifications = []string{
	"component_not_present",
	"vulnerable_code_not_present",
	"vulnerable_code_not_in_execute_path",
	"vulnerable_code_cannot_be_controlled_by_adversary",
	"inline_mitigations_already_exist",
	"risk_accepted",
}

type muteView struct {
	ID            int64      `json:"id"`
	Vuln          string     `json:"vuln"`
	SiteID        *int64     `json:"site_id"` // null: whole fleet
	Site          string     `json:"site"`
	Justification string     `json:"justification"`
	Note          string     `json:"note"`
	CreatedBy     string     `json:"created_by"` // email, '' if the user was removed
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     *time.Time `json:"expires_at"`
	Active        bool       `json:"active"`
}

// mutes: GET /mutes, active ones; ?all=1 with ended and expired ones.
func (a *API) mutes(w http.ResponseWriter, r *http.Request) {
	v, err := a.view(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	rows, err := a.q.ListMutes(r.Context(), r.URL.Query().Get("all") == "1")
	if err != nil {
		a.fail(w, r, err)
		return
	}
	// Limited to some sites: only the mutes on them. A fleet-wide mute's
	// note can be about any site.
	rows = slices.DeleteFunc(rows, func(m db.ListMutesRow) bool {
		return !v.IsAll() && (!m.SiteID.Valid || !v.Has(m.SiteID.Int64))
	})
	out := make([]muteView, len(rows))
	for i, m := range rows {
		out[i] = muteView{
			ID: m.ID, Vuln: m.VulnID, Justification: m.Justification, Note: m.Note,
			CreatedBy: m.CreatedByEmail, CreatedAt: m.CreatedAt, ExpiresAt: m.ExpiresAt, Active: m.Active,
		}
		if m.SiteID.Valid {
			out[i].SiteID = &m.SiteID.Int64
			out[i].Site = vulns.SiteName(m.SiteDomains, m.SitePath)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// addMute: POST /mutes {vuln, site_id?, justification, note, expires_at?}.
// vuln is the id the vulnerability list shows (the CVE when there is one).
func (a *API) addMute(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Vuln          string     `json:"vuln"`
		SiteID        *int64     `json:"site_id"`
		Justification string     `json:"justification"`
		Note          string     `json:"note"`
		ExpiresAt     *time.Time `json:"expires_at"`
	}
	if !decode(w, r, &req) {
		return
	}
	req.Vuln, req.Note = strings.TrimSpace(req.Vuln), strings.TrimSpace(req.Note)
	switch {
	case req.Vuln == "":
		writeError(w, http.StatusBadRequest, "vuln is required")
		return
	case !slices.Contains(justifications, req.Justification):
		writeError(w, http.StatusBadRequest, "justification must be one of: "+strings.Join(justifications, ", "))
		return
	case req.Note == "":
		writeError(w, http.StatusBadRequest, "note is required: say why")
		return
	case req.ExpiresAt != nil && !req.ExpiresAt.After(a.Now()):
		writeError(w, http.StatusBadRequest, "expires_at must be in the future")
		return
	}
	ctx := r.Context()
	// Store the id the fleet view groups by, whichever id or alias was given:
	// a mute on GHSA-… must also cover the CVE's other advisories.
	matches, err := a.q.VulnsMatching(ctx, req.Vuln)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if len(matches) == 0 {
		writeError(w, http.StatusBadRequest, "unknown vulnerability "+req.Vuln)
		return
	}
	req.Vuln = vulns.CanonicalID(matches[0].ID, matches[0].Aliases)
	var site pgtype.Int8
	if req.SiteID != nil {
		if _, err := a.q.GetSite(ctx, *req.SiteID); err != nil {
			a.fail(w, r, err) // 404 for an unknown site
			return
		}
		site = pgtype.Int8{Int64: *req.SiteID, Valid: true}
	}
	var id int64
	err = db.InTx(ctx, a.Pool, func(q *db.Queries, _ pgx.Tx) error {
		exists, err := q.ActiveMuteExists(ctx, db.ActiveMuteExistsParams{VulnID: req.Vuln, SiteID: site})
		if err != nil || exists {
			return err
		}
		me, _ := auth.UserFrom(ctx)
		id, err = q.InsertMute(ctx, db.InsertMuteParams{
			VulnID: req.Vuln, SiteID: site, Justification: req.Justification, Note: req.Note,
			CreatedBy: pgtype.Int8{Int64: me.ID, Valid: me.ID != 0}, ExpiresAt: req.ExpiresAt,
		})
		return err
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if id == 0 {
		writeError(w, http.StatusConflict, "already muted")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]int64{"id": id})
}

// endMute: DELETE /mutes/{id}. Ends the mute now; the record stays.
func (a *API) endMute(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	n, err := a.q.EndMute(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if n == 0 {
		writeError(w, http.StatusNotFound, "no active mute with that id")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
