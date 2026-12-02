// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"golang.org/x/crypto/bcrypt"

	"github.com/copanhq/copan/internal/server/auth"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/ingest"
	"github.com/copanhq/copan/internal/server/notify"
	"github.com/copanhq/copan/internal/server/secrets"
)

func pgInt8(v int64) pgtype.Int8 { return pgtype.Int8{Int64: v, Valid: true} }

// ---- servers ----

func (a *API) enroll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 100 {
		writeError(w, http.StatusBadRequest, "name is required (max 100 characters)")
		return
	}
	token, id, err := ingest.Enroll(r.Context(), a.Pool, name, ingest.DefaultEnrollTTL)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	u, _ := auth.UserFrom(r.Context())
	a.Log.Info("server added", "server_id", id, "name", name, "by", u.Email)
	writeJSON(w, http.StatusCreated, map[string]any{
		"server_id":  id,
		"token":      token,
		"expires_at": a.Now().Add(ingest.DefaultEnrollTTL),
		"command":    "curl -fsSL " + a.PublicURL + "/install.sh | sudo sh -s -- --server " + a.PublicURL + " --enroll " + token,
	})
}

func (a *API) deleteServer(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	n, err := a.q.DeleteServer(r.Context(), id)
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

// ---- channels ----

// channelView never includes config: it holds secrets (bot tokens).
type channelView struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	Enabled     bool      `json:"enabled"`
	MinSeverity string    `json:"min_severity"`
	CreatedAt   time.Time `json:"created_at"`
}

func viewChannel(c db.AlertChannel) channelView {
	return channelView{c.ID, c.Name, c.Type, c.Enabled, c.MinSeverity, c.CreatedAt}
}

func (a *API) channelTypes(w http.ResponseWriter, r *http.Request) {
	type t struct {
		Type    string          `json:"type"`
		Example json.RawMessage `json:"example"`
	}
	var out []t
	for _, typ := range notify.Types() {
		out = append(out, t{typ, json.RawMessage(notify.ExampleConfig(typ))})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) channels(w http.ResponseWriter, r *http.Request) {
	list, err := a.q.ListChannels(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out := make([]channelView, len(list))
	for i, c := range list {
		out[i] = viewChannel(c)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) addChannel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string          `json:"name"`
		Type        string          `json:"type"`
		Config      json.RawMessage `json:"config"`
		MinSeverity string          `json:"min_severity"`
	}
	if !decode(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if req.MinSeverity == "" {
		req.MinSeverity = notify.SeverityWarning
	}
	if req.MinSeverity != notify.SeverityWarning && req.MinSeverity != notify.SeverityCritical {
		writeError(w, http.StatusBadRequest, "min_severity must be warning or critical")
		return
	}
	if _, err := notify.New(req.Type, req.Config); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sealed, err := a.Secrets.Seal(secrets.ChannelConfig, req.Config)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	c, err := a.q.CreateChannel(r.Context(), db.CreateChannelParams{Name: req.Name, Type: req.Type, Config: sealed, MinSeverity: req.MinSeverity})
	if err != nil {
		if strings.Contains(err.Error(), "alert_channels_name_key") {
			writeError(w, http.StatusConflict, "a channel with that name exists")
			return
		}
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, viewChannel(c))
}

// updateChannel changes any of enabled, name, min_severity and config.
// Config keys are merged over the stored config, so an edit can replace one
// field (a Telegram chat_id) without resending the secrets next to it.
func (a *API) updateChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var req struct {
		Enabled     *bool           `json:"enabled"`
		Name        *string         `json:"name"`
		MinSeverity *string         `json:"min_severity"`
		Config      json.RawMessage `json:"config"`
	}
	if !decode(w, r, &req) {
		return
	}
	c, err := a.q.GetChannel(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	name, minSev := c.Name, c.MinSeverity
	if req.Name != nil {
		if name = strings.TrimSpace(*req.Name); name == "" {
			writeError(w, http.StatusBadRequest, "name is required")
			return
		}
	}
	if req.MinSeverity != nil {
		if minSev = *req.MinSeverity; minSev != notify.SeverityWarning && minSev != notify.SeverityCritical {
			writeError(w, http.StatusBadRequest, "min_severity must be warning or critical")
			return
		}
	}
	var sealed json.RawMessage
	if len(req.Config) > 0 && string(req.Config) != "null" {
		var patch map[string]json.RawMessage
		if err := json.Unmarshal(req.Config, &patch); err != nil {
			writeError(w, http.StatusBadRequest, "config must be a JSON object")
			return
		}
		if len(patch) > 0 {
			merged, err := mergeChannelConfig(a.Secrets, c.Config, patch)
			if err != nil {
				a.fail(w, r, err)
				return
			}
			if _, err := notify.New(c.Type, merged); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if sealed, err = a.Secrets.Seal(secrets.ChannelConfig, merged); err != nil {
				a.fail(w, r, err)
				return
			}
		}
	}

	err = pgx.BeginFunc(r.Context(), a.Pool, func(tx pgx.Tx) error {
		q := a.q.WithTx(tx)
		if name != c.Name || minSev != c.MinSeverity {
			if c, err = q.UpdateChannel(r.Context(), db.UpdateChannelParams{ID: id, Name: name, MinSeverity: minSev}); err != nil {
				return err
			}
		}
		if sealed != nil {
			if err := q.SetChannelConfig(r.Context(), db.SetChannelConfigParams{ID: id, Config: sealed}); err != nil {
				return err
			}
		}
		if req.Enabled != nil {
			if _, err := q.SetChannelEnabled(r.Context(), db.SetChannelEnabledParams{Name: c.Name, Enabled: *req.Enabled}); err != nil {
				return err
			}
			c.Enabled = *req.Enabled
		}
		return nil
	})
	if err != nil {
		if strings.Contains(err.Error(), "alert_channels_name_key") {
			writeError(w, http.StatusConflict, "a channel with that name exists")
			return
		}
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, viewChannel(c))
}

// mergeChannelConfig opens a stored channel config and overlays patch on it.
func mergeChannelConfig(box *secrets.Box, stored json.RawMessage, patch map[string]json.RawMessage) (json.RawMessage, error) {
	plain, err := box.Open(secrets.ChannelConfig, stored)
	if err != nil {
		return nil, err
	}
	cur := map[string]json.RawMessage{}
	if err := json.Unmarshal(plain, &cur); err != nil {
		return nil, err
	}
	for k, v := range patch {
		cur[k] = v
	}
	return json.Marshal(cur)
}

func (a *API) testChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	c, err := a.q.GetChannel(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	ch, err := notify.FromStored(a.Secrets, c.Type, c.Config)
	if err == nil {
		err = ch.Send(r.Context(), notify.Message{Event: notify.EventTest, Detail: "Sent from the Çopan dashboard."})
	}
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) deleteChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	c, err := a.q.GetChannel(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if _, err := a.q.DeleteChannel(r.Context(), c.Name); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- users ----

func (a *API) users(w http.ResponseWriter, r *http.Request) {
	list, err := a.q.ListUsers(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, nonNilSlice(list))
}

func (a *API) addUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Name     string `json:"name"`
		Role     string `json:"role"`
		Password string `json:"password"`
	}
	if !decode(w, r, &req) {
		return
	}
	email := auth.NormalizeEmail(req.Email)
	if !strings.Contains(email, "@") {
		writeError(w, http.StatusBadRequest, "a valid email is required")
		return
	}
	if req.Role != auth.RoleAdmin && req.Role != auth.RoleViewer {
		writeError(w, http.StatusBadRequest, "role must be admin or viewer")
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := a.q.CreateUser(r.Context(), db.CreateUserParams{Email: email, Name: strings.TrimSpace(req.Name), PasswordHash: hash, Role: req.Role})
	if err != nil {
		if strings.Contains(err.Error(), "users_email_key") {
			writeError(w, http.StatusConflict, "a user with that email exists")
			return
		}
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, u)
}

func (a *API) updateUser(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var req struct {
		Role     *string `json:"role"`
		Disabled *bool   `json:"disabled"`
	}
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	u, err := a.q.UserByID(ctx, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	me, _ := auth.UserFrom(ctx)
	losesAdmin := u.Role == auth.RoleAdmin && !u.Disabled &&
		((req.Role != nil && *req.Role != auth.RoleAdmin) || (req.Disabled != nil && *req.Disabled))
	if losesAdmin && !a.anotherAdmin(w, r) {
		return
	}
	if id == me.ID && req.Disabled != nil && *req.Disabled {
		writeError(w, http.StatusBadRequest, "you can't disable yourself")
		return
	}
	if req.Role != nil {
		if *req.Role != auth.RoleAdmin && *req.Role != auth.RoleViewer {
			writeError(w, http.StatusBadRequest, "role must be admin or viewer")
			return
		}
		if _, err := a.q.SetUserRole(ctx, db.SetUserRoleParams{ID: id, Role: *req.Role}); err != nil {
			a.fail(w, r, err)
			return
		}
	}
	if req.Disabled != nil {
		if _, err := a.q.SetUserDisabled(ctx, db.SetUserDisabledParams{ID: id, Disabled: *req.Disabled}); err != nil {
			a.fail(w, r, err)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) deleteUser(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	me, _ := auth.UserFrom(r.Context())
	if id == me.ID {
		writeError(w, http.StatusBadRequest, "you can't remove yourself")
		return
	}
	u, err := a.q.UserByID(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if u.Role == auth.RoleAdmin && !u.Disabled && !a.anotherAdmin(w, r) {
		return
	}
	if _, err := a.q.DeleteUser(r.Context(), id); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// anotherAdmin answers 400 if the change would leave no active admin.
func (a *API) anotherAdmin(w http.ResponseWriter, r *http.Request) bool {
	n, err := a.q.CountActiveAdmins(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return false
	}
	if n <= 1 {
		writeError(w, http.StatusBadRequest, "this is the last active admin; make someone else admin first")
		return false
	}
	return true
}

func (a *API) changePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !decode(w, r, &req) {
		return
	}
	me, _ := auth.UserFrom(r.Context())
	u, err := a.q.UserByID(r.Context(), me.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Current)) != nil {
		writeError(w, http.StatusBadRequest, "current password is wrong")
		return
	}
	hash, err := auth.HashPassword(req.New)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := a.q.SetUserPassword(r.Context(), db.SetUserPasswordParams{ID: me.ID, PasswordHash: hash}); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
