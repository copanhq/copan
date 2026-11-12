// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/vulns"
)

// exposureView is one site_vulns row: a site exposed to a vulnerability
// through one package version, from OpenedAt until ClosedAt (null: still).
type exposureView struct {
	ID          int64      `json:"id"`
	Vuln        string     `json:"vuln"`   // display id, the CVE when there is one
	OSVID       string     `json:"osv_id"` // the advisory it came from
	Severity    string     `json:"severity"`
	Summary     string     `json:"summary"`
	URL         string     `json:"url"`
	Ecosystem   string     `json:"ecosystem"`
	Package     string     `json:"package"`
	Version     string     `json:"version"`
	Direct      bool       `json:"direct"`
	Dev         bool       `json:"dev"`
	OpenedAt    time.Time  `json:"opened_at"`
	ClosedAt    *time.Time `json:"closed_at"`
	CloseReason string     `json:"close_reason,omitempty"`
	// Opened when history began: exposed since some earlier, unknown time.
	Backfilled bool `json:"backfilled"`
}

const (
	historyDays    = 90
	historyDaysMax = 365
)

// siteVulnHistory: GET /sites/{id}/vulns/history?days=N. Exposures still
// open and those that ended within the last N days, latest first.
func (a *API) siteVulnHistory(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	days := historyDays
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > historyDaysMax {
			writeError(w, http.StatusBadRequest, "days must be 1-"+strconv.Itoa(historyDaysMax))
			return
		}
		days = n
	}
	if _, ok := a.see(w, r, func(v view) bool { return v.Has(id) }); !ok {
		return
	}
	ctx := r.Context()
	if _, err := a.q.GetSite(ctx, id); err != nil {
		a.fail(w, r, err)
		return
	}
	since := a.Now().AddDate(0, 0, -days)
	rows, err := a.q.SiteVulnHistory(ctx, db.SiteVulnHistoryParams{SiteID: id, Since: since})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out := make([]exposureView, len(rows))
	for i, e := range rows {
		out[i] = exposureView{
			ID: e.ID, Vuln: vulns.DisplayID(e.VulnID, e.Aliases), OSVID: e.VulnID,
			Severity: e.Severity, Summary: e.Summary, URL: e.Url,
			Ecosystem: e.Ecosystem, Package: e.Name, Version: e.Version, Direct: e.Direct, Dev: e.Dev,
			OpenedAt: e.OpenedAt, ClosedAt: e.ClosedAt, CloseReason: e.CloseReason.String, Backfilled: e.Backfilled,
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"since": since, "exposures": out})
}
