// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package vulns

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/copanhq/copan/internal/server/db"
)

// EOL statuses.
const (
	EOLEnded     = "eol"       // past end of life: no security fixes
	EOLSoon      = "soon"      // ends within EOLSoonWindow
	EOLSupported = "supported" //
	EOLUnknown   = "unknown"   // product or cycle not in endoflife.date
)

const EOLSoonWindow = 180 * 24 * time.Hour

// Product describes an endoflife.date product copan tracks.
type Product struct {
	Slug  string // endoflife.date product: php, nodejs, ubuntu
	Label string // for people: PHP, Node.js, Ubuntu
}

// Products, by what they're called in copan's data: runtime keys (php,
// python, node), stacks (laravel, django, nextjs), os-release IDs.
var (
	runtimeProducts = map[string]Product{
		"php": {"php", "PHP"}, "python": {"python", "Python"}, "node": {"nodejs", "Node.js"},
	}
	frameworkProducts = map[string]Product{
		"laravel": {"laravel", "Laravel"}, "django": {"django", "Django"}, "nextjs": {"nextjs", "Next.js"},
	}
	osProducts = map[string]Product{
		"ubuntu": {"ubuntu", "Ubuntu"}, "debian": {"debian", "Debian"}, "rocky": {"rocky-linux", "Rocky Linux"},
		"almalinux": {"almalinux", "AlmaLinux"}, "centos": {"centos", "CentOS"}, "rhel": {"rhel", "RHEL"},
		"alpine": {"alpine-linux", "Alpine Linux"},
	}
	// The host's OpenSSL, and nginx's when it runs another one (OpenResty, custom builds).
	opensslProduct      = Product{"openssl", "OpenSSL"}
	nginxOpenSSLProduct = Product{"openssl", "OpenSSL (nginx)"}
)

// TrackedProducts are fetched from endoflife.date.
func TrackedProducts() []string {
	var out []string
	for _, m := range []map[string]Product{runtimeProducts, frameworkProducts, osProducts} {
		for _, p := range m {
			out = append(out, p.Slug)
		}
	}
	out = append(out, opensslProduct.Slug)
	slices.Sort(out)
	return out
}

// EndOfLife is a client for https://endoflife.date/docs/api/v1/.
type EndOfLife struct {
	BaseURL string // default https://endoflife.date/api/v1
	HTTP    *http.Client
}

func NewEndOfLife() *EndOfLife {
	return &EndOfLife{BaseURL: "https://endoflife.date/api/v1", HTTP: &http.Client{Timeout: 30 * time.Second}}
}

type Cycle struct {
	Cycle       string
	ReleaseDate *time.Time
	EOLFrom     *time.Time
	IsEOL       bool
	IsLTS       bool
	Latest      string
}

// Cycles fetches all release cycles of a product.
func (e *EndOfLife) Cycles(ctx context.Context, product string) ([]Cycle, error) {
	url := strings.TrimRight(e.BaseURL, "/") + "/products/" + product + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "copan-server (+https://github.com/copanhq/copan)")
	resp, err := e.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("endoflife.date: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("endoflife.date: %s: HTTP %d", product, resp.StatusCode)
	}
	var body struct {
		Result struct {
			Releases []struct {
				Name        string  `json:"name"`
				ReleaseDate *string `json:"releaseDate"`
				IsLTS       bool    `json:"isLts"`
				IsEOL       bool    `json:"isEol"`
				EOLFrom     *string `json:"eolFrom"`
				Latest      *struct {
					Name string `json:"name"`
				} `json:"latest"`
			} `json:"releases"`
		} `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&body); err != nil {
		return nil, fmt.Errorf("endoflife.date: %s: %w", product, err)
	}
	out := make([]Cycle, 0, len(body.Result.Releases))
	for _, r := range body.Result.Releases {
		c := Cycle{Cycle: r.Name, IsEOL: r.IsEOL, IsLTS: r.IsLTS, ReleaseDate: parseDay(r.ReleaseDate), EOLFrom: parseDay(r.EOLFrom)}
		if r.Latest != nil {
			c.Latest = r.Latest.Name
		}
		out = append(out, c)
	}
	return out, nil
}

func parseDay(s *string) *time.Time {
	if s == nil {
		return nil
	}
	t, err := time.Parse(time.DateOnly, *s)
	if err != nil {
		return nil
	}
	return &t
}

// SyncEOL refreshes eol_cycles for every tracked product. A failing product
// keeps its previous data.
func SyncEOL(ctx context.Context, pool *pgxpool.Pool, e *EndOfLife, log *slog.Logger) (products int, err error) {
	q := db.New(pool)
	var firstErr error
	for _, prod := range TrackedProducts() {
		cycles, err := e.Cycles(ctx, prod)
		if err != nil {
			log.Warn("eol sync: product skipped", "product", prod, "err", err)
			firstErr = cmp.Or(firstErr, err)
			continue
		}
		var p db.UpsertEOLCyclesParams
		for _, c := range cycles {
			p.Products = append(p.Products, prod)
			p.Cycles = append(p.Cycles, c.Cycle)
			p.ReleaseDates = append(p.ReleaseDates, pgDate(c.ReleaseDate))
			p.EolFroms = append(p.EolFroms, pgDate(c.EOLFrom))
			p.IsEols = append(p.IsEols, c.IsEOL)
			p.IsLtss = append(p.IsLtss, c.IsLTS)
			p.Latests = append(p.Latests, c.Latest)
		}
		if len(p.Products) == 0 {
			continue
		}
		p.FetchedAt = time.Now()
		if err := q.UpsertEOLCycles(ctx, p); err != nil {
			return products, err
		}
		products++
	}
	if products == 0 && firstErr != nil {
		return 0, firstErr
	}
	return products, nil
}

func pgDate(t *time.Time) pgtype.Date {
	if t == nil {
		return pgtype.Date{}
	}
	return pgtype.Date{Time: *t, Valid: true}
}

// ---- evaluation ----

// Component is one versioned thing on a site or server.
type Component struct {
	Product Product
	Version string // as reported: 8.2, 3.12.8, 22.04, 11.31.0
	// OS package providing it ("libssl3t64 3.0.13-0ubuntu3.6"): the distro
	// backports fixes, so upstream EOL matters only once the OS is EOL too.
	Package string
}

// Status of one component against endoflife.date.
type Status struct {
	Component
	Cycle   string
	Status  string
	EOLFrom *time.Time
	Latest  string // latest release of the newest cycle, the upgrade target
}

func (s Status) Name() string { return s.Product.Label + " " + cmp.Or(s.Cycle, s.Version) }

// Catalog is eol_cycles in memory: product → cycle → data, plus each
// product's newest cycle.
type Catalog struct {
	cycles map[string]map[string]db.EolCycle
	newest map[string]db.EolCycle
}

func LoadCatalog(ctx context.Context, q *db.Queries) (*Catalog, error) {
	rows, err := q.ListEOLCycles(ctx)
	if err != nil {
		return nil, err
	}
	c := &Catalog{cycles: map[string]map[string]db.EolCycle{}, newest: map[string]db.EolCycle{}}
	for _, r := range rows {
		if c.cycles[r.Product] == nil {
			c.cycles[r.Product] = map[string]db.EolCycle{}
		}
		c.cycles[r.Product][r.Cycle] = r
		if n, ok := c.newest[r.Product]; !ok || (r.ReleaseDate.Valid && (!n.ReleaseDate.Valid || r.ReleaseDate.Time.After(n.ReleaseDate.Time))) {
			c.newest[r.Product] = r
		}
	}
	return c, nil
}

// Status finds the component's release cycle: "major.minor.patch" for
// OpenSSL 1.x (1.1.1w → 1.1.1), then "major.minor" (php 8.2, django 5.2,
// ubuntu 22.04, openssl 3.0), then "major" (laravel 11, node 22, debian 12).
func (c *Catalog) Status(comp Component, now time.Time) Status {
	st := Status{Component: comp, Status: EOLUnknown}
	cycles := c.cycles[comp.Product.Slug]
	if cycles == nil || comp.Version == "" {
		return st
	}
	parts := strings.Split(strings.TrimPrefix(comp.Version, "v"), ".")
	var cands []string
	if len(parts) >= 3 {
		if patch := leadingDigits(parts[2]); patch != "" { // 2k-fips → 2
			cands = append(cands, parts[0]+"."+parts[1]+"."+patch)
		}
	}
	if len(parts) >= 2 {
		cands = append(cands, parts[0]+"."+parts[1])
	}
	cands = append(cands, parts[0])
	for _, cand := range cands {
		cy, ok := cycles[cand]
		if !ok {
			continue
		}
		st.Cycle = cand
		if n, ok := c.newest[comp.Product.Slug]; ok {
			st.Latest = n.Latest
		}
		if cy.EolFrom.Valid {
			t := cy.EolFrom.Time
			st.EOLFrom = &t
		}
		switch {
		case cy.IsEol || (st.EOLFrom != nil && !now.Before(*st.EOLFrom)):
			st.Status = EOLEnded
		case st.EOLFrom != nil && st.EOLFrom.Sub(now) < EOLSoonWindow:
			st.Status = EOLSoon
		default:
			st.Status = EOLSupported
		}
		return st
	}
	return st
}

// SiteComponents: the runtime(s) and framework a site runs.
func SiteComponents(stack string, runtime map[string]string, frameworkVersion string) []Component {
	var out []Component
	for _, key := range []string{"php", "python", "node"} {
		if v := runtime[key]; v != "" {
			out = append(out, Component{Product: runtimeProducts[key], Version: v})
		}
	}
	if p, ok := frameworkProducts[stack]; ok && frameworkVersion != "" {
		out = append(out, Component{Product: p, Version: frameworkVersion})
	}
	return out
}

// ServerComponents: a server's OS and OpenSSL, as far as tracked. nginx's
// OpenSSL counts separately only when it is another version than the system's.
func ServerComponents(s db.ListServersOSRow) []Component {
	var out []Component
	if c, ok := OSComponent(s.OsID, s.OsVersion); ok {
		out = append(out, c)
	}
	if s.OpensslVersion != "" {
		out = append(out, Component{Product: opensslProduct, Version: s.OpensslVersion, Package: s.OpensslPackage})
	}
	if v := s.NginxOpensslVersion; v != "" && v != s.OpensslVersion {
		out = append(out, Component{Product: nginxOpenSSLProduct, Version: v, Package: s.NginxOpensslPackage})
	}
	return out
}

// IsOS: the component is the operating system itself.
func (c Component) IsOS() bool {
	return slices.Contains(slices.Collect(maps.Values(osProducts)), c.Product)
}

func leadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

// OSComponent maps os-release ID/VERSION_ID to a product, if tracked.
func OSComponent(id, version string) (Component, bool) {
	p, ok := osProducts[strings.ToLower(id)]
	if !ok || version == "" {
		return Component{}, false
	}
	return Component{Product: p, Version: version}, true
}
