// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"context"
	"net/http"
	"slices"

	"github.com/copanhq/copan/internal/server/auth"
	"github.com/copanhq/copan/internal/server/checks"
	"github.com/copanhq/copan/internal/server/scope"
)

type scopeKey struct{}

// withScope stores the signed-in user's scope for the handlers. Every /api
// read takes it from here; without it (a route outside this middleware) the
// zero Scope shows nothing.
func (a *API) withScope(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := auth.UserFrom(r.Context())
		sc, err := a.ScopeFor(r.Context(), u)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), scopeKey{}, sc)))
	})
}

// requireAllSites guards the admin routes: they act on the fleet (servers,
// channels, users, DNS approvals), so a user limited to some sites can't
// use them, whatever the role.
func requireAllSites(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sc, _ := r.Context().Value(scopeKey{}).(scope.Scope); !sc.IsAll() {
			writeError(w, http.StatusForbidden, "not available to users limited to some sites")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// allSites is the default ScopeFor: every user sees the whole fleet.
func allSites(context.Context, auth.User) (scope.Scope, error) { return scope.All(), nil }

// view is what one request may see. A site in scope makes its server and
// the checks on its domains visible too.
type view struct {
	scope.Scope
	servers []int64 // sorted; nil for the whole fleet
	checks  []int64
}

func (a *API) view(r *http.Request) (view, error) {
	sc, _ := r.Context().Value(scopeKey{}).(scope.Scope)
	v := view{Scope: sc}
	if sc.IsAll() {
		return v, nil
	}
	_, ids := sc.Args()
	sites, err := a.q.ScopedSites(r.Context(), ids)
	if err != nil {
		return v, err
	}
	var domains []string
	v.servers = []int64{}
	for _, s := range sites {
		v.servers = append(v.servers, s.ServerID)
		domains = append(domains, s.Domains...)
	}
	slices.Sort(v.servers)
	v.servers = slices.Compact(v.servers)
	targets, _ := checks.Targets(domains)
	cs, err := a.q.ChecksForTargets(r.Context(), nonNil(targets))
	if err != nil {
		return v, err
	}
	v.checks = make([]int64, len(cs))
	for i, c := range cs {
		v.checks[i] = c.ID
	}
	slices.Sort(v.checks)
	return v, nil
}

func (v view) hasServer(id int64) bool {
	_, ok := slices.BinarySearch(v.servers, id)
	return v.IsAll() || ok
}

func (v view) hasCheck(id int64) bool {
	_, ok := slices.BinarySearch(v.checks, id)
	return v.IsAll() || ok
}

// alertArgs are the parameters of alert_in_scope, in its order.
func (v view) alertArgs() (all bool, servers, checks, sites []int64) {
	all, sites = v.Args()
	return all, nonNilIDs(v.servers), nonNilIDs(v.checks), sites
}

func nonNilIDs(s []int64) []int64 {
	if s == nil {
		return []int64{}
	}
	return s
}

// see builds the request's view and checks that it includes one object; if
// not it answers 404, as for an id that doesn't exist, and returns false.
func (a *API) see(w http.ResponseWriter, r *http.Request, visible func(view) bool) (view, bool) {
	v, err := a.view(r)
	if err != nil {
		a.fail(w, r, err)
		return v, false
	}
	if !visible(v) {
		writeError(w, http.StatusNotFound, "not found")
		return v, false
	}
	return v, true
}
