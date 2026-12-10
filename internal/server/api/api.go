// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package api is the dashboard's JSON API under /api. Reads need a logged-in
// user; changes to servers, channels and users need an admin.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/copanhq/copan/internal/server/auth"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/scope"
	"github.com/copanhq/copan/internal/server/secrets"
)

type API struct {
	Pool      *pgxpool.Pool
	Auth      *auth.Auth
	Log       *slog.Logger
	PublicURL string // for the install command shown after "Add server"
	Version   string // of copan-server, for exported documents
	Now       func() time.Time
	// Secrets seals alert channel configs (bot tokens, passwords).
	Secrets *secrets.Box
	// ScopeFor is the sites a user may see; default: the whole fleet.
	ScopeFor func(context.Context, auth.User) (scope.Scope, error)

	q *db.Queries
}

// Handler returns the router; mount it at /api.
func (a *API) Handler() http.Handler {
	a.q = db.New(a.Pool)
	if a.Log == nil {
		a.Log = slog.Default()
	}
	if a.Now == nil {
		a.Now = time.Now
	}
	if a.ScopeFor == nil {
		a.ScopeFor = allSites
	}
	r := chi.NewRouter()
	r.Use(auth.SameOrigin)
	r.Post("/auth/login", a.Auth.Login)
	r.Group(func(r chi.Router) {
		r.Use(a.Auth.RequireUser, a.withScope)
		r.Get("/auth/me", a.Auth.Me)
		r.Post("/auth/logout", a.Auth.Logout)
		r.Post("/auth/password", a.changePassword)

		r.Get("/overview", a.overview)
		r.Get("/servers", a.servers)
		r.Get("/servers/{id}", a.server)
		r.Get("/servers/{id}/metrics", a.serverMetrics)
		r.Get("/servers/{id}/nginx", a.serverNginx)
		r.Get("/servers/{id}/nginx/logs", a.serverNginxLogs)
		r.Get("/servers/{id}/nginx/ips", a.serverNginxIPs)
		r.Get("/servers/{id}/auth", a.serverAuth)
		r.Get("/servers/{id}/auth/logs", a.serverAuthLogs)
		r.Get("/sites", a.sites)
		r.Get("/sites/{id}", a.site)
		r.Get("/sites/{id}/deploys", a.siteDeploys)
		r.Get("/sites/{id}/vulns/history", a.siteVulnHistory)
		r.Get("/sites/{id}/sbom", a.siteSBOM)
		r.Get("/checks/{id}/runs", a.checkRuns)
		r.Get("/alerts", a.alerts)
		r.Get("/vulns", a.vulns)
		r.Get("/eol", a.eol)
		r.Get("/packages", a.packages)
		r.Get("/mutes", a.mutes)
		r.Get("/outdated", a.outdatedPackages)

		r.Group(func(r chi.Router) {
			r.Use(auth.RequireAdmin, requireAllSites)
			r.Post("/servers", a.enroll)
			r.Delete("/servers/{id}", a.deleteServer)
			r.Post("/mutes", a.addMute)
			r.Delete("/mutes/{id}", a.endMute)
			r.Post("/checks/{id}/dns/accept", a.acceptDNS)
			r.Patch("/checks/{id}/dns", a.updateDNS)
			r.Get("/channel-types", a.channelTypes)
			r.Get("/channels", a.channels)
			r.Post("/channels", a.addChannel)
			r.Patch("/channels/{id}", a.updateChannel)
			r.Post("/channels/{id}/test", a.testChannel)
			r.Delete("/channels/{id}", a.deleteChannel)
			r.Get("/alert-thresholds", a.alertThresholds)
			r.Put("/alert-thresholds", a.setAlertThreshold)
			r.Delete("/alert-thresholds/{id}", a.deleteAlertThreshold)
			r.Get("/ssl-reminders", a.sslReminders)
			r.Put("/ssl-reminders", a.setSSLReminders)
			r.Delete("/ssl-reminders", a.deleteSSLReminders)
			r.Get("/agent-updates", a.agentUpdates)
			r.Put("/agent-updates/rollout", a.setRollout)
			r.Get("/users", a.users)
			r.Post("/users", a.addUser)
			r.Patch("/users/{id}", a.updateUser)
			r.Delete("/users/{id}", a.deleteUser)
		})
	})
	r.NotFound(func(w http.ResponseWriter, r *http.Request) { writeError(w, http.StatusNotFound, "no such endpoint") })
	return r
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// fail answers a handler error: 404 for missing rows, 500 (logged) otherwise.
func (a *API) fail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Context().Err() != nil {
		return // client went away
	}
	a.Log.Error("api", "path", r.URL.Path, "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return false
	}
	return true
}

func idParam(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad id")
		return 0, false
	}
	return id, true
}

// ranges for charts: how far back, and the bucket the points are averaged into.
var ranges = map[string]struct {
	since  time.Duration
	bucket string
}{
	"1h":  {time.Hour, "1 minute"},
	"6h":  {6 * time.Hour, "5 minutes"},
	"24h": {24 * time.Hour, "15 minutes"},
	"7d":  {7 * 24 * time.Hour, "2 hours"},
	"30d": {30 * 24 * time.Hour, "6 hours"},
	"90d": {90 * 24 * time.Hour, "12 hours"},
	"1y":  {365 * 24 * time.Hour, "1 day"},
}

func rangeParam(r *http.Request) (string, time.Duration, string) {
	key := r.URL.Query().Get("range")
	rg, ok := ranges[key]
	if !ok {
		key, rg = "24h", ranges["24h"]
	}
	return key, rg.since, rg.bucket
}
