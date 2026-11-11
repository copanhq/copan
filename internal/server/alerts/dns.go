// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/copanhq/copan/internal/server/checks"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/notify"
)

// DNSBroken: DNS doesn't work for a zone or hostname (critical, after two
// failed runs in a row), or the registry and the zone disagree on the
// nameservers (warning).
type DNSBroken struct{}

func (DNSBroken) Name() string { return "dns_broken" }

func (DNSBroken) Evaluate(ctx context.Context, q *db.Queries, _ time.Time) ([]Finding, error) {
	var out []Finding
	for _, typ := range []string{checks.TypeDNSZone, checks.TypeDNS} {
		failing, err := q.FailingChecks(ctx, db.FailingChecksParams{Type: typ, Statuses: []string{checks.StatusFail}, MinFails: 2})
		if err != nil {
			return nil, err
		}
		for _, c := range failing {
			out = append(out, Finding{Subject: fmt.Sprintf("check:%d", c.ID), Severity: notify.SeverityCritical, Title: "DNS broken: " + c.Target, Detail: c.Message})
		}
		warn, err := q.ChecksWithStatus(ctx, db.ChecksWithStatusParams{Type: typ, Statuses: []string{checks.StatusWarn}})
		if err != nil {
			return nil, err
		}
		for _, c := range warn {
			out = append(out, Finding{Subject: fmt.Sprintf("check:%d", c.ID), Severity: notify.SeverityWarning, Title: "DNS misconfigured: " + c.Target, Detail: c.Message})
		}
	}
	return out, nil
}

// DNSChanged: a zone's or hostname's records differ from the approved ones.
// It stays open until an admin accepts the change or DNS goes back.
//
// Critical when the nameservers changed (what a hijacked registrar account
// looks like) or when a hostname that pointed at the server hosting the site
// no longer does; warning otherwise.
type DNSChanged struct{}

func (DNSChanged) Name() string { return "dns_changed" }

func (DNSChanged) Evaluate(ctx context.Context, q *db.Queries, _ time.Time) ([]Finding, error) {
	rows, err := q.DNSChecksWithBaselines(ctx)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, r := range rows {
		current, approved, ok := dnsSnapshots(r.Detail, r.Approved)
		if !ok {
			continue // a failed run recorded no records: nothing to compare
		}
		changes := checks.DiffDNS(approved, current, r.IgnoreAddresses)
		if len(changes) == 0 {
			continue
		}

		f := Finding{Subject: fmt.Sprintf("check:%d", r.ID), Severity: notify.SeverityWarning, Title: "DNS changed: " + r.Target}
		var lines []string
		for _, ch := range changes {
			lines = append(lines, ch.String())
			if ch.Set == checks.RecNS {
				f.Severity, f.Title = notify.SeverityCritical, "Nameservers changed: "+r.Target
			}
		}
		if r.Type == checks.TypeDNS && f.Severity != notify.SeverityCritical {
			addrs, err := q.HostingAddrsForDomain(ctx, r.Target)
			if err != nil {
				return nil, err
			}
			was, is := pointsAt(approved, addrs), pointsAt(current, addrs)
			if len(was) > 0 && len(is) == 0 {
				f.Severity, f.Title = notify.SeverityCritical, "DNS no longer points at the server: "+r.Target
				lines = append(lines, fmt.Sprintf("it pointed at %s, an address of the server hosting the site", strings.Join(was, ", ")))
			}
		}
		by := "the first check"
		if r.ApprovedBy != "" {
			by = r.ApprovedBy
		}
		lines = append(lines, fmt.Sprintf("approved %s by %s; accept the change on the site page if it was intended", r.ApprovedAt.UTC().Format("2006-01-02 15:04 UTC"), by))
		f.Detail = strings.Join(lines, "\n")
		out = append(out, f)
	}
	return out, nil
}

func dnsSnapshots(detail, approved json.RawMessage) (current, base checks.DNSRecords, ok bool) {
	var d struct {
		Records *checks.DNSRecords `json:"records"`
	}
	if json.Unmarshal(detail, &d) != nil || d.Records == nil {
		return nil, nil, false
	}
	if json.Unmarshal(approved, &base) != nil {
		return nil, nil, false
	}
	return *d.Records, base, true
}

// pointsAt returns the record's A/AAAA values that are among addrs.
func pointsAt(r checks.DNSRecords, addrs []string) []string {
	var out []string
	for _, ip := range slices.Concat(r[checks.RecA], r[checks.RecAAAA]) {
		if slices.Contains(addrs, ip) {
			out = append(out, ip)
		}
	}
	return out
}
