// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package vulns

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/scope"
)

// Affected is one site hit by a vulnerability.
type Affected struct {
	SiteID     int64    `json:"site_id"`
	Site       string   `json:"site"` // first domain, or path
	ServerID   int64    `json:"server_id"`
	ServerName string   `json:"server_name"`
	Package    string   `json:"package"`
	Version    string   `json:"version"`
	FixedIn    []string `json:"fixed_in"`
	Direct     bool     `json:"direct"`
	Dev        bool     `json:"dev"`
	// The mute covering this site, with FleetFilter.IncludeMuted; muted
	// sites are left out otherwise.
	Muted *Mute `json:"muted,omitempty"`
}

// Mute is an active vuln_mutes row as it applies to one affected site.
type Mute struct {
	ID            int64      `json:"id"`
	Justification string     `json:"justification"`
	Fleet         bool       `json:"fleet"` // muted on every site, not only this one
	ExpiresAt     *time.Time `json:"expires_at"`
}

// VulnGroup is one vulnerability and every live site it affects.
type VulnGroup struct {
	ID        string     `json:"id"`
	Display   string     `json:"display"`
	Summary   string     `json:"summary"`
	Severity  string     `json:"severity"`
	URL       string     `json:"url"`
	Score     float64    `json:"score"`
	HasScore  bool       `json:"has_score"`
	FirstSeen time.Time  `json:"first_seen"`
	Sites     []Affected `json:"sites"`
}

type FleetFilter struct {
	// Sites to include. The zero Scope includes none: pass scope.All() for
	// the whole fleet.
	Scope      scope.Scope
	Severities []string // default: all
	DirectOnly bool
	IncludeDev bool
	// Keep muted sites, marked with Affected.Muted. Default: leave them out,
	// and a vulnerability muted on all its sites with them.
	IncludeMuted bool
}

// FleetVulns groups vulnerable (package, site) pairs by vulnerability, worst first.
func FleetVulns(ctx context.Context, q *db.Queries, f FleetFilter) ([]VulnGroup, error) {
	sev := f.Severities
	if len(sev) == 0 {
		sev = []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityUnknown}
	}
	all, ids := f.Scope.Args()
	rows, err := q.FleetVulns(ctx, db.FleetVulnsParams{Severities: sev, DirectOnly: f.DirectOnly, IncludeDev: f.IncludeDev, AllSites: all, SiteIds: ids})
	if err != nil {
		return nil, err
	}
	// Group by CVE: the GitHub advisory and the ecosystem's record for the
	// same CVE are one vulnerability. Keep the worst rating and every fix.
	var out []VulnGroup
	idx := map[string]int{}
	for _, r := range rows {
		key := CanonicalID(r.VulnID, r.Aliases)
		i, ok := idx[key]
		if !ok {
			i = len(out)
			idx[key] = i
			out = append(out, VulnGroup{
				ID: key, Display: key, Summary: r.Summary, Severity: r.Severity, URL: r.Url,
				Score: r.CvssScore.Float64, HasScore: r.CvssScore.Valid, FirstSeen: r.FirstSeenAt,
			})
		}
		g := &out[i]
		if severityRank(r.Severity) < severityRank(g.Severity) {
			g.Severity = r.Severity
		}
		if r.CvssScore.Valid && (!g.HasScore || r.CvssScore.Float64 > g.Score) {
			g.Score, g.HasScore = r.CvssScore.Float64, true
		}
		if strings.HasPrefix(r.VulnID, "GHSA-") && r.Summary != "" { // GitHub's summaries are the readable ones
			g.Summary, g.URL = r.Summary, r.Url
		}
		if r.FirstSeenAt.Before(g.FirstSeen) {
			g.FirstSeen = r.FirstSeenAt
		}
		a := Affected{
			SiteID: r.SiteID, Site: SiteName(r.Domains, r.Path), ServerID: r.ServerID, ServerName: r.ServerName,
			Package: r.Package, Version: r.Version, FixedIn: r.FixedIn, Direct: r.Direct, Dev: r.Dev,
		}
		if j := slices.IndexFunc(g.Sites, func(x Affected) bool {
			return x.SiteID == a.SiteID && x.Package == a.Package && x.Version == a.Version
		}); j >= 0 {
			for _, f := range a.FixedIn {
				if !slices.Contains(g.Sites[j].FixedIn, f) {
					g.Sites[j].FixedIn = append(g.Sites[j].FixedIn, f)
				}
			}
			continue
		}
		g.Sites = append(g.Sites, a)
	}
	for i := range out {
		for j := range out[i].Sites {
			slices.SortFunc(out[i].Sites[j].FixedIn, CompareVersions)
		}
	}
	if out, err = applyMutes(ctx, q, out, f.IncludeMuted); err != nil {
		return nil, err
	}
	slices.SortStableFunc(out, func(a, b VulnGroup) int {
		if d := severityRank(a.Severity) - severityRank(b.Severity); d != 0 {
			return d
		}
		switch {
		case a.Score > b.Score:
			return -1
		case a.Score < b.Score:
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// applyMutes marks or drops the muted sites of each group. A mute on the
// site wins over a fleet-wide one.
func applyMutes(ctx context.Context, q *db.Queries, groups []VulnGroup, include bool) ([]VulnGroup, error) {
	rows, err := q.ActiveMutes(ctx)
	if err != nil || len(rows) == 0 {
		return groups, err
	}
	type key struct {
		vuln string
		site int64 // 0: fleet-wide
	}
	mutes := make(map[key]Mute, len(rows))
	for _, m := range rows {
		k := key{m.VulnID, m.SiteID.Int64}
		mutes[k] = Mute{ID: m.ID, Justification: m.Justification, Fleet: !m.SiteID.Valid, ExpiresAt: m.ExpiresAt}
	}
	out := groups[:0]
	for _, g := range groups {
		sites := g.Sites[:0]
		for _, a := range g.Sites {
			m, ok := mutes[key{g.ID, a.SiteID}]
			if !ok {
				m, ok = mutes[key{g.ID, 0}]
			}
			if ok {
				if !include {
					continue
				}
				a.Muted = &m
			}
			sites = append(sites, a)
		}
		if len(sites) > 0 {
			g.Sites = sites
			out = append(out, g)
		}
	}
	return out, nil
}

func severityRank(s string) int {
	switch s {
	case SeverityCritical:
		return 0
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 3
	}
	return 4
}

// SiteEOL is a site's runtime/framework statuses, or a server's OS and OpenSSL statuses.
type SiteEOL struct {
	SiteID     int64 // 0 for a server's OS
	Site       string
	ServerID   int64
	ServerName string
	Statuses   []Status
}

// FleetEOL evaluates the runtimes and framework of every live site in scope,
// and the OS and OpenSSL of every server hosting one, against endoflife.date.
func FleetEOL(ctx context.Context, q *db.Queries, sc scope.Scope, now time.Time) ([]SiteEOL, error) {
	all, ids := sc.Args()
	cat, err := LoadCatalog(ctx, q)
	if err != nil {
		return nil, err
	}
	var out []SiteEOL
	servers, err := q.ListServersOS(ctx, db.ListServersOSParams{AllSites: all, SiteIds: ids})
	if err != nil {
		return nil, err
	}
	for _, s := range servers {
		if e, ok := serverEOL(cat, s, now); ok {
			out = append(out, e)
		}
	}
	sites, err := q.ListLiveSitesForEOL(ctx, db.ListLiveSitesForEOLParams{AllSites: all, SiteIds: ids})
	if err != nil {
		return nil, err
	}
	for _, s := range sites {
		var rt map[string]string
		json.Unmarshal(s.Runtime, &rt)
		comps := SiteComponents(s.Stack, rt, s.FrameworkVersion)
		if len(comps) == 0 {
			continue
		}
		e := SiteEOL{SiteID: s.ID, Site: SiteName(s.Domains, s.Path), ServerID: s.ServerID, ServerName: s.ServerName}
		for _, c := range comps {
			e.Statuses = append(e.Statuses, cat.Status(c, now))
		}
		out = append(out, e)
	}
	return out, nil
}

// ServerEOL is one server's OS and OpenSSL statuses; false when nothing is tracked.
func ServerEOL(ctx context.Context, q *db.Queries, sc scope.Scope, serverID int64, now time.Time) (SiteEOL, bool, error) {
	all, ids := sc.Args()
	servers, err := q.ListServersOS(ctx, db.ListServersOSParams{AllSites: all, SiteIds: ids})
	if err != nil {
		return SiteEOL{}, false, err
	}
	for _, s := range servers {
		if s.ID != serverID {
			continue
		}
		cat, err := LoadCatalog(ctx, q)
		if err != nil {
			return SiteEOL{}, false, err
		}
		e, ok := serverEOL(cat, s, now)
		return e, ok, nil
	}
	return SiteEOL{}, false, nil
}

func serverEOL(cat *Catalog, s db.ListServersOSRow, now time.Time) (SiteEOL, bool) {
	comps := ServerComponents(s)
	if len(comps) == 0 {
		return SiteEOL{}, false
	}
	e := SiteEOL{ServerID: s.ID, ServerName: s.Name, Site: s.OsName}
	for _, c := range comps {
		e.Statuses = append(e.Statuses, cat.Status(c, now))
	}
	return e, true
}

// SiteName is how a site is shown: its first domain, or its path.
func SiteName(domains []string, path string) string {
	if len(domains) > 0 {
		return domains[0]
	}
	return path
}

// CompareVersions orders versions by their numeric parts (9.52.17 < 10.50.4),
// falling back to text for non-numeric parts (15.6.0-canary.59).
func CompareVersions(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		an, aerr := strconv.Atoi(as[i])
		bn, berr := strconv.Atoi(bs[i])
		switch {
		case aerr == nil && berr == nil && an != bn:
			if an < bn {
				return -1
			}
			return 1
		case aerr != nil || berr != nil:
			if c := strings.Compare(as[i], bs[i]); c != 0 {
				return c
			}
		}
	}
	return len(as) - len(bs)
}
