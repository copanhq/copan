// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"slices"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/outdated"
	"github.com/copanhq/copan/internal/server/vulns"
)

type latest struct {
	Latest  string
	ByMajor map[string]string
}

// latestFor looks up the registries' latest releases of a site's packages,
// keyed "ecosystem/name". Packages never looked up are absent.
func (a *API) latestFor(ctx context.Context, pkgs []db.ListSitePackagesRow) (map[string]latest, error) {
	p := db.PackageLatestForParams{Ecosystems: []string{}, Names: []string{}}
	for _, k := range pkgs {
		if k.Direct {
			p.Ecosystems, p.Names = append(p.Ecosystems, k.Ecosystem), append(p.Names, k.Name)
		}
	}
	rows, err := a.q.PackageLatestFor(ctx, p)
	if err != nil {
		return nil, err
	}
	out := make(map[string]latest, len(rows))
	for _, r := range rows {
		if r.Latest == "" {
			continue // not in the registry
		}
		l := latest{Latest: r.Latest}
		json.Unmarshal(r.ByMajor, &l.ByMajor)
		out[r.Ecosystem+"/"+r.Name] = l
	}
	return out, nil
}

type outdatedSite struct {
	SiteID     int64  `json:"site_id"`
	Site       string `json:"site"`
	ServerName string `json:"server_name"`
	Version    string `json:"version"`
	Dev        bool   `json:"dev"`
	outdated.Update
}

type outdatedPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Latest    string `json:"latest"`
	// Sites using it as a direct dependency, and how many are behind by
	// each kind of step.
	Using int            `json:"using"`
	Major int            `json:"major"`
	Minor int            `json:"minor"`
	Patch int            `json:"patch"`
	Sites []outdatedSite `json:"sites"` // the ones behind, furthest first
}

// outdatedPackages: GET /outdated[?dev=1]. Direct dependencies with at least
// one site in scope behind the registry, most sites behind first.
func (a *API) outdatedPackages(w http.ResponseWriter, r *http.Request) {
	v, err := a.view(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	all, ids := v.Args()
	rows, err := a.q.FleetDirectPackages(r.Context(), db.FleetDirectPackagesParams{
		IncludeDev: r.URL.Query().Get("dev") == "1", AllSites: all, SiteIds: ids,
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var out []*outdatedPackage
	byKey := map[string]*outdatedPackage{}
	for _, row := range rows {
		key := row.Ecosystem + "/" + row.Name
		p := byKey[key]
		if p == nil {
			p = &outdatedPackage{Ecosystem: row.Ecosystem, Name: row.Name, Latest: row.Latest, Sites: []outdatedSite{}}
			byKey[key] = p
			out = append(out, p)
		}
		p.Using++
		var byMajor map[string]string
		json.Unmarshal(row.ByMajor, &byMajor)
		u := outdated.Classify(row.Version, row.Latest, byMajor)
		switch u.Kind {
		case outdated.Major:
			p.Major++
		case outdated.Minor:
			p.Minor++
		case outdated.Patch:
			p.Patch++
		default:
			continue
		}
		p.Sites = append(p.Sites, outdatedSite{
			SiteID: row.SiteID, Site: vulns.SiteName(row.Domains, row.Path), ServerName: row.ServerName,
			Version: row.Version, Dev: row.Dev, Update: u,
		})
	}
	behind := func(p *outdatedPackage) int { return p.Major + p.Minor + p.Patch }
	out = slices.DeleteFunc(out, func(p *outdatedPackage) bool { return behind(p) == 0 })
	rank := map[string]int{outdated.Major: 0, outdated.Minor: 1, outdated.Patch: 2}
	for _, p := range out {
		slices.SortStableFunc(p.Sites, func(a, b outdatedSite) int {
			return cmp.Or(rank[a.Kind]-rank[b.Kind], outdated.Compare(a.Version, b.Version))
		})
	}
	slices.SortStableFunc(out, func(a, b *outdatedPackage) int {
		return cmp.Or(behind(b)-behind(a), b.Major-a.Major, cmp.Compare(a.Name, b.Name))
	})
	writeJSON(w, http.StatusOK, nonNilSlice(out))
}
