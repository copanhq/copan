// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/copanhq/copan/internal/server/alerts"
	"github.com/copanhq/copan/internal/server/db"
)

// ---- alert thresholds (CPU, memory, disk, network) ----

type thresholdValues struct {
	Warn     float64 `json:"warn"`
	Critical float64 `json:"critical"`
	Minutes  int     `json:"minutes"` // sustained for; 0 for disk
}

type thresholdRow struct {
	ID         int64  `json:"id"`
	ServerID   *int64 `json:"server_id"` // null: the fleet default
	ServerName string `json:"server_name,omitempty"`
	Metric     string `json:"metric"`
	thresholdValues
	UpdatedAt time.Time `json:"updated_at"`
}

type thresholdMetricView struct {
	Metric   string          `json:"metric"`
	Label    string          `json:"label"`
	Unit     string          `json:"unit"`
	Max      float64         `json:"max"` // 0: no limit
	Windowed bool            `json:"windowed"`
	Default  thresholdValues `json:"default"` // built in
	Fleet    *thresholdRow   `json:"fleet"`   // set in the dashboard; null: the built-in default applies
}

func valuesOf(t alerts.Threshold) thresholdValues {
	return thresholdValues{Warn: t.Warn, Critical: t.Critical, Minutes: int(t.Window / time.Minute)}
}

func (a *API) alertThresholds(w http.ResponseWriter, r *http.Request) {
	rows, err := a.q.ListAlertThresholds(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out := struct {
		Metrics   []thresholdMetricView `json:"metrics"`
		Overrides []thresholdRow        `json:"overrides"`
	}{Metrics: []thresholdMetricView{}, Overrides: []thresholdRow{}}
	fleet := map[string]*thresholdRow{}
	for _, t := range rows {
		row := thresholdRow{ID: t.ID, Metric: t.Metric, ServerName: t.ServerName.String, UpdatedAt: t.UpdatedAt,
			thresholdValues: thresholdValues{Warn: t.Warn, Critical: t.Critical, Minutes: int(t.WindowSeconds / 60)}}
		if t.ServerID.Valid {
			row.ServerID = &t.ServerID.Int64
			out.Overrides = append(out.Overrides, row)
		} else {
			fleet[t.Metric] = &row
		}
	}
	for _, m := range alerts.ThresholdMetrics {
		out.Metrics = append(out.Metrics, thresholdMetricView{
			Metric: m.Key, Label: m.Label, Unit: m.Unit, Max: m.Max, Windowed: m.Windowed,
			Default: valuesOf(m.Default), Fleet: fleet[m.Key],
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// setAlertThreshold sets the fleet default (server_id null) or one server's
// override for a metric.
func (a *API) setAlertThreshold(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Metric   string `json:"metric"`
		ServerID *int64 `json:"server_id"`
		thresholdValues
	}
	if !decode(w, r, &req) {
		return
	}
	m, ok := alerts.LookupThresholdMetric(req.Metric)
	if !ok {
		writeError(w, http.StatusBadRequest, "metric must be cpu, mem, disk or net")
		return
	}
	t := alerts.Threshold{Warn: req.Warn, Critical: req.Critical}
	if m.Windowed {
		t.Window = time.Duration(req.Minutes) * time.Minute
	}
	if err := m.Validate(t); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	server := pgtype.Int8{}
	if req.ServerID != nil {
		if _, err := a.q.GetServer(ctx, *req.ServerID); errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusBadRequest, "no such server")
			return
		} else if err != nil {
			a.fail(w, r, err)
			return
		}
		server = pgInt8(*req.ServerID)
	}
	row, err := a.q.SetAlertThreshold(ctx, db.SetAlertThresholdParams{
		ServerID: server, Metric: m.Key, Warn: t.Warn, Critical: t.Critical, WindowSeconds: int32(t.Window / time.Second),
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, thresholdRow{ID: row.ID, ServerID: req.ServerID, Metric: row.Metric, UpdatedAt: row.UpdatedAt, thresholdValues: valuesOf(t)})
}

// deleteAlertThreshold resets a fleet default to the built-in one, or
// removes a server's override.
func (a *API) deleteAlertThreshold(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	n, err := a.q.DeleteAlertThreshold(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if n == 0 {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- SSL certificate expiry reminders ----

type sslRemindersValues struct {
	Days         []int `json:"days"`          // days before expiry, longest first
	CriticalDays int   `json:"critical_days"` // within this many days: critical; 0: only expired or invalid
}

type sslRemindersView struct {
	Default sslRemindersValues  `json:"default"` // built in
	Fleet   *sslRemindersValues `json:"fleet"`   // set in the dashboard; null: the built-in default applies
	MaxDays int                 `json:"max_days"`
	// UpdatedAt of the dashboard setting; null with Fleet.
	UpdatedAt *time.Time `json:"updated_at"`
}

func sslValuesOf(s alerts.SSLReminders) sslRemindersValues {
	return sslRemindersValues{Days: s.Days, CriticalDays: s.CriticalDays}
}

func (a *API) sslRemindersView(row *db.SslReminder) sslRemindersView {
	v := sslRemindersView{Default: sslValuesOf(alerts.DefaultSSLReminders), MaxDays: alerts.MaxSSLReminderDays}
	if row != nil {
		s := alerts.SSLReminders{CriticalDays: int(row.CriticalDays)}
		for _, d := range row.Days {
			s.Days = append(s.Days, int(d))
		}
		fleet := sslValuesOf(s)
		v.Fleet, v.UpdatedAt = &fleet, &row.UpdatedAt
	}
	return v
}

func (a *API) sslReminders(w http.ResponseWriter, r *http.Request) {
	row, err := a.q.GetSSLReminders(r.Context())
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		writeJSON(w, http.StatusOK, a.sslRemindersView(nil))
	case err != nil:
		a.fail(w, r, err)
	default:
		writeJSON(w, http.StatusOK, a.sslRemindersView(&row))
	}
}

// setSSLReminders sets the days before expiry at which certificate alerts
// notify. An open alert keeps the reminders it already sent.
func (a *API) setSSLReminders(w http.ResponseWriter, r *http.Request) {
	var req sslRemindersValues
	if !decode(w, r, &req) {
		return
	}
	s, err := alerts.SSLReminders{Days: req.Days, CriticalDays: req.CriticalDays}.Normalize()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	days := make([]int16, len(s.Days))
	for i, d := range s.Days {
		days[i] = int16(d)
	}
	row, err := a.q.SetSSLReminders(r.Context(), db.SetSSLRemindersParams{Days: days, CriticalDays: int16(s.CriticalDays)})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a.sslRemindersView(&row))
}

// deleteSSLReminders resets the reminders to the built-in default.
func (a *API) deleteSSLReminders(w http.ResponseWriter, r *http.Request) {
	if _, err := a.q.DeleteSSLReminders(r.Context()); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
