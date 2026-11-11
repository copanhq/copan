// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/copanhq/copan/internal/server/auth"
	"github.com/copanhq/copan/internal/server/checks"
	"github.com/copanhq/copan/internal/server/db"
)

// dnsView is one DNS check on the site page: what DNS says now, what was
// approved, and the difference the dns_changed alert is about.
type dnsView struct {
	CheckID         int64              `json:"check_id"`
	Type            string             `json:"type"`
	Target          string             `json:"target"`
	Status          string             `json:"status"`
	Message         string             `json:"message"`
	CheckedAt       *time.Time         `json:"checked_at"`
	Records         checks.DNSRecords  `json:"records"`  // null when the last run recorded none
	Approved        checks.DNSRecords  `json:"approved"` // null before the first complete run
	ApprovedAt      *time.Time         `json:"approved_at"`
	ApprovedBy      string             `json:"approved_by"`
	IgnoreAddresses bool               `json:"ignore_addresses"`
	Changes         []checks.DNSChange `json:"changes"`
	HostingAddrs    []string           `json:"hosting_addrs"` // addresses of the servers that serve the hostname
}

func (a *API) dnsViews(ctx context.Context, cs []db.Check) ([]dnsView, error) {
	var ids []int64
	for _, c := range cs {
		if c.Type == checks.TypeDNS || c.Type == checks.TypeDNSZone {
			ids = append(ids, c.ID)
		}
	}
	if len(ids) == 0 {
		return []dnsView{}, nil
	}
	bs, err := a.q.DNSBaselinesForChecks(ctx, ids)
	if err != nil {
		return nil, err
	}
	byCheck := map[int64]db.DnsBaseline{}
	for _, b := range bs {
		byCheck[b.CheckID] = b
	}
	out := []dnsView{}
	for _, c := range cs {
		if c.Type != checks.TypeDNS && c.Type != checks.TypeDNSZone {
			continue
		}
		v := dnsView{CheckID: c.ID, Type: c.Type, Target: c.Target, Status: c.Status, Message: c.Message,
			CheckedAt: c.CheckedAt, Changes: []checks.DNSChange{}, HostingAddrs: []string{}}
		var d struct {
			Records checks.DNSRecords `json:"records"`
		}
		json.Unmarshal(c.Detail, &d)
		v.Records = d.Records
		if b, ok := byCheck[c.ID]; ok {
			json.Unmarshal(b.Records, &v.Approved)
			at := b.ApprovedAt
			v.ApprovedAt, v.ApprovedBy, v.IgnoreAddresses = &at, b.ApprovedBy, b.IgnoreAddresses
			if v.Records != nil && c.Status != checks.StatusUnknown && c.Status != checks.StatusPending {
				v.Changes = append(v.Changes, checks.DiffDNS(v.Approved, v.Records, b.IgnoreAddresses)...)
			}
		}
		if c.Type == checks.TypeDNS {
			if v.HostingAddrs, err = a.q.HostingAddrsForDomain(ctx, c.Target); err != nil {
				return nil, err
			}
			v.HostingAddrs = nonNil(v.HostingAddrs)
		}
		out = append(out, v)
	}
	return out, nil
}

// acceptDNS approves what a DNS check sees now; its dns_changed alert
// resolves on the next evaluation.
func (a *API) acceptDNS(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	me, _ := auth.UserFrom(r.Context())
	_, err := a.q.AcceptDNSBaseline(r.Context(), db.AcceptDNSBaselineParams{CheckID: id, At: a.Now(), ApprovedBy: me.Email})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusConflict, "nothing to accept: not a DNS check, or its last run recorded no records")
		return
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.Log.Info("dns change accepted", "check_id", id, "by", me.Email)
	a.writeDNSView(w, r, id)
}

// updateDNS changes a DNS check's settings: {"ignore_addresses": true}.
func (a *API) updateDNS(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var req struct {
		IgnoreAddresses bool `json:"ignore_addresses"`
	}
	if !decode(w, r, &req) {
		return
	}
	if _, err := a.q.SetDNSIgnoreAddresses(r.Context(), db.SetDNSIgnoreAddressesParams{CheckID: id, IgnoreAddresses: req.IgnoreAddresses}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusConflict, "not a DNS check, or it hasn't run yet")
			return
		}
		a.fail(w, r, err)
		return
	}
	a.writeDNSView(w, r, id)
}

func (a *API) writeDNSView(w http.ResponseWriter, r *http.Request, id int64) {
	c, err := a.q.GetCheck(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	vs, err := a.dnsViews(r.Context(), []db.Check{c})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, vs[0])
}
