// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package alerts

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/notify"
	"github.com/copanhq/copan/internal/server/scope"
	"github.com/copanhq/copan/internal/server/vulns"
)

// VulnDirect: high or critical vulnerabilities in a direct, non-dev
// dependency of a live site. One alert per vulnerable package version across
// the fleet, listing its vulnerabilities and sites: upgrading that version is
// the action, and per-CVE alerts would flood the channel (a first sync of a
// real fleet finds dozens). It resolves when no live site runs the version.
// A new CVE for an already-alerting version updates the alert's text.
type VulnDirect struct{}

func (VulnDirect) Name() string { return "vuln" }

type pkgVulns struct {
	eco, name, version string
	severity           string
	vulns              []vulns.VulnGroup
	sites              []string
}

func (VulnDirect) Evaluate(ctx context.Context, q *db.Queries, _ time.Time) ([]Finding, error) {
	groups, err := vulns.FleetVulns(ctx, q, vulns.FleetFilter{
		Scope:      scope.All(),
		Severities: []string{vulns.SeverityCritical, vulns.SeverityHigh},
		DirectOnly: true,
	})
	if err != nil {
		return nil, err
	}
	var order []string
	byPkg := map[string]*pkgVulns{}
	for _, g := range groups { // worst first, so each package's list is too
		for _, a := range g.Sites {
			key := a.Package + "@" + a.Version
			p := byPkg[key]
			if p == nil {
				p = &pkgVulns{name: a.Package, version: a.Version, severity: g.Severity}
				byPkg[key] = p
				order = append(order, key)
			}
			if g.Severity == vulns.SeverityCritical {
				p.severity = vulns.SeverityCritical
			}
			if !slices.ContainsFunc(p.vulns, func(v vulns.VulnGroup) bool { return v.ID == g.ID }) {
				gg := g
				gg.Sites = []vulns.Affected{a} // this package's fixed versions
				p.vulns = append(p.vulns, gg)
			}
			if s := a.Site + " (" + a.ServerName + ")"; !slices.Contains(p.sites, s) {
				p.sites = append(p.sites, s)
			}
		}
	}

	var out []Finding
	for _, key := range order {
		p := byPkg[key]
		sev := notify.SeverityWarning
		if p.severity == vulns.SeverityCritical {
			sev = notify.SeverityCritical
		}
		var b strings.Builder
		for i, v := range p.vulns {
			if i == 5 {
				fmt.Fprintf(&b, "… and %d more (copan-server vulns)\n", len(p.vulns)-5)
				break
			}
			fmt.Fprintf(&b, "%s %s: %s", v.Severity, v.Display, oneLine(v.Summary, 90))
			if f := v.Sites[0].FixedIn; len(f) > 0 {
				fmt.Fprintf(&b, " (fixed in %s)", strings.Join(f, ", "))
			}
			b.WriteString("\n")
		}
		sites := p.sites
		if len(sites) > 10 {
			sites = append(sites[:10:10], fmt.Sprintf("and %d more", len(p.sites)-10))
		}
		fmt.Fprintf(&b, "Sites: %s", strings.Join(sites, ", "))
		out = append(out, Finding{
			Subject:  "pkg:" + key,
			Severity: sev,
			Title: fmt.Sprintf("%s %s: %s on %s", p.name, p.version,
				plural(len(p.vulns), "critical/high vulnerability", "critical/high vulnerabilities"),
				plural(len(p.sites), "site", "sites")),
			Detail: b.String(),
		})
	}
	return out, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// EOLSoftware: a site's runtime or framework, or a server's OS or OpenSSL,
// past its end of life (no more security fixes). One alert per site / per server.
type EOLSoftware struct{}

func (EOLSoftware) Name() string { return "eol" }

func (EOLSoftware) Evaluate(ctx context.Context, q *db.Queries, now time.Time) ([]Finding, error) {
	fleet, err := vulns.FleetEOL(ctx, q, scope.All(), now)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, e := range fleet {
		var names, details []string
		onlyOS := true
		for _, s := range alertableEOL(e.Statuses) {
			names = append(names, s.Name())
			onlyOS = onlyOS && s.IsOS()
			d := s.Name() + " is end-of-life"
			if s.EOLFrom != nil {
				d = fmt.Sprintf("%s reached end of life %s", s.Name(), s.EOLFrom.Format(time.DateOnly))
			}
			if s.Latest != "" {
				d += " (latest: " + s.Latest + ")"
			}
			details = append(details, d)
		}
		if len(names) == 0 {
			continue
		}
		f := Finding{Severity: notify.SeverityWarning, Detail: strings.Join(details, "\n"), ServerID: e.ServerID}
		if e.SiteID == 0 { // subject stays ":os" with OpenSSL in it: one alert per server
			f.Subject = fmt.Sprintf("server:%d:os", e.ServerID)
			what := "OS"
			if !onlyOS {
				what = "system software"
			}
			f.Title = fmt.Sprintf("End-of-life %s on %s: %s", what, e.ServerName, strings.Join(names, ", "))
		} else {
			f.Subject = fmt.Sprintf("site:%d", e.SiteID)
			f.Title = fmt.Sprintf("End-of-life software on %s: %s", e.Site, strings.Join(names, ", "))
		}
		out = append(out, f)
	}
	return out, nil
}

// alertableEOL: the ended statuses worth an alert. A distro-packaged OpenSSL
// past upstream EOL still gets backported fixes while its OS is supported, so
// it alerts only together with an ended OS. An untracked OS (not in
// endoflife.date) gets the benefit of the doubt.
func alertableEOL(st []vulns.Status) []vulns.Status {
	osEnded := slices.ContainsFunc(st, func(s vulns.Status) bool { return s.IsOS() && s.Status == vulns.EOLEnded })
	var out []vulns.Status
	for _, s := range st {
		if s.Status == vulns.EOLEnded && (s.Package == "" || osEnded) {
			out = append(out, s)
		}
	}
	return out
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
