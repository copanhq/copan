// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package scope is the set of sites a reader may see: the whole fleet, or
// some sites (a client's, a team's). Every dashboard read is filtered by it.
//
// The zero Scope sees nothing, so a read that forgets to pass one fails
// closed. Code that reads for the fleet itself (alert rules, the CLI) says
// so with All.
package scope

import "slices"

type Scope struct {
	all   bool
	sites []int64
}

// All is the whole fleet, including sites added later.
func All() Scope { return Scope{all: true} }

// Sites is only these sites.
func Sites(ids ...int64) Scope {
	s := slices.Clone(ids)
	slices.Sort(s)
	return Scope{sites: slices.Compact(s)}
}

func (s Scope) IsAll() bool { return s.all }

// Has reports whether the site is in scope.
func (s Scope) Has(siteID int64) bool {
	if s.all {
		return true
	}
	_, ok := slices.BinarySearch(s.sites, siteID)
	return ok
}

// Args are the (all_sites, site_ids) parameters of the scoped queries:
// "@all_sites::boolean OR s.id = ANY (@site_ids::bigint[])".
func (s Scope) Args() (all bool, siteIDs []int64) {
	if s.sites == nil {
		return s.all, []int64{}
	}
	return s.all, s.sites
}
