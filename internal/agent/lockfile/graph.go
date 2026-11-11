// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package lockfile

// depGraph works out which packages are dev-only, for lock files that don't
// record it (yarn, bun, pnpm 9, uv, some poetry). Anything reachable from a
// production root is production; anything reachable only from dev roots is dev.
type depGraph struct {
	edges map[string][]string
}

func newDepGraph() *depGraph { return &depGraph{edges: map[string][]string{}} }

func (g *depGraph) edge(from, to string) {
	if to != "" {
		g.edges[from] = append(g.edges[from], to)
	}
}

func (g *depGraph) reach(roots []string) map[string]bool {
	seen := map[string]bool{}
	stack := append([]string(nil), roots...)
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		stack = append(stack, g.edges[n]...)
	}
	return seen
}

// classify returns, for a node id, whether it is a root (direct dependency)
// and whether it is dev-only. A node reachable from no root (an incomplete
// graph) counts as production: better a dev tool in the report than a missed
// production package.
func (g *depGraph) classify(prod, dev []string) func(id string) (direct, devOnly bool) {
	p, d := g.reach(prod), g.reach(dev)
	roots := map[string]bool{}
	for _, r := range prod {
		roots[r] = true
	}
	for _, r := range dev {
		roots[r] = true
	}
	return func(id string) (bool, bool) { return roots[id], d[id] && !p[id] }
}
