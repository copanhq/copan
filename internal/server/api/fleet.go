// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/copanhq/copan/internal/server/checks"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/outdated"
	"github.com/copanhq/copan/internal/server/scope"
	"github.com/copanhq/copan/internal/server/vulns"
)

// An agent reports every 30s; this long without a report and it's "silent"
// (the agent_silent alert uses the same threshold).
const silentAfter = 3 * time.Minute

type serverSummary struct {
	ID           int64              `json:"id"`
	Name         string             `json:"name"`
	Hostname     string             `json:"hostname"`
	OS           string             `json:"os"`
	Nginx        string             `json:"nginx"`       // "1.24.0", "openresty 1.25.3.1"; "" unknown
	ModSecurity  bool               `json:"modsecurity"` // connector loaded
	Fail2ban     string             `json:"fail2ban"`    // on | no_jails | off | unknown (no systemd state); "" not installed
	Fail2banVer  string             `json:"fail2ban_version"`
	AgentVersion string             `json:"agent_version"`
	Update       *agentUpdateStatus `json:"update"` // nil: the agent can't update itself
	LastSeenAt   *time.Time         `json:"last_seen_at"`
	Status       string             `json:"status"` // online | silent | pending (not enrolled yet)
	Sites        int32              `json:"sites"`
	Critical     int32              `json:"critical"`
	Warning      int32              `json:"warning"`
	CPU          *float64           `json:"cpu_pct"`
	Mem          *float64           `json:"mem_pct"`
	Disk         *float64           `json:"disk_pct"` // fullest mount
	Load         *float64           `json:"load"`
	Cores        *float64           `json:"cores"`
}

func (a *API) serverSummaries(r *http.Request, v view) ([]serverSummary, error) {
	all, servers, checks, sites := v.alertArgs()
	rows, err := a.q.ServersOverview(r.Context(), db.ServersOverviewParams{AllSites: all, SiteIds: sites, ServerIds: servers, CheckIds: checks})
	if err != nil {
		return nil, err
	}
	latest, err := a.q.FleetLatestMetrics(r.Context())
	if err != nil {
		return nil, err
	}
	type key struct {
		id   int64
		name string
	}
	m := map[key]float64{}
	for _, l := range latest {
		k := key{l.ServerID, l.Name}
		if v, ok := m[k]; !ok || l.Value > v { // disk: worst mount
			m[k] = l.Value
		}
	}
	get := func(id int64, name string) *float64 {
		if v, ok := m[key{id, name}]; ok {
			return &v
		}
		return nil
	}
	now := a.Now()
	out := make([]serverSummary, 0, len(rows))
	for _, s := range rows {
		st := "online"
		switch {
		case !s.Enrolled || s.LastSeenAt == nil:
			st = "pending"
		case now.Sub(*s.LastSeenAt) > silentAfter:
			st = "silent"
		}
		out = append(out, serverSummary{
			ID: s.ID, Name: s.Name, Hostname: s.Hostname, OS: s.Os, AgentVersion: s.AgentVersion,
			Nginx: nginxLabel(s.NginxProduct, s.NginxVersion), ModSecurity: s.Modsecurity,
			Fail2ban: s.Fail2ban, Fail2banVer: s.Fail2banVersion,
			Update:     updateStatus(s.UpdateState, s.UpdateVersion, s.UpdateError, s.UpdateChangedAt),
			LastSeenAt: s.LastSeenAt, Status: st, Sites: s.Sites, Critical: s.Critical, Warning: s.Warning,
			CPU: get(s.ID, "cpu.usage_pct"), Mem: get(s.ID, "mem.used_pct"), Disk: get(s.ID, "disk.used_pct"),
			Load: get(s.ID, "load.1"), Cores: get(s.ID, "cpu.cores"),
		})
	}
	return out, nil
}

func (a *API) overview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	v, err := a.view(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	servers, err := a.serverSummaries(r, v)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var resp struct {
		Servers struct {
			Total   int `json:"total"`
			Online  int `json:"online"`
			Silent  int `json:"silent"`
			Pending int `json:"pending"`
		} `json:"servers"`
		Sites  int            `json:"sites"`
		Alerts map[string]int `json:"alerts"`
		Vulns  struct {
			Critical int `json:"critical"`
			High     int `json:"high"`
			Packages int `json:"packages"` // vulnerable package versions
			// Fixed on sites in the last 30 days, same scope; median time to
			// fix them, null while none has a known start.
			Fixed30d         int      `json:"fixed_30d"`
			MedianFixSeconds *float64 `json:"median_fix_seconds"`
		} `json:"vulns"`
		EOL struct {
			Ended int `json:"ended"`
			Soon  int `json:"soon"`
		} `json:"eol"`
		Uptime struct {
			Up    int `json:"up"`
			Down  int `json:"down"`
			Total int `json:"total"`
		} `json:"uptime"`
		ServerList []serverSummary `json:"server_list"`
		OpenAlerts []alertView     `json:"open_alerts"`
	}
	resp.ServerList = servers
	for _, s := range servers {
		resp.Servers.Total++
		switch s.Status {
		case "online":
			resp.Servers.Online++
		case "silent":
			resp.Servers.Silent++
		default:
			resp.Servers.Pending++
		}
		resp.Sites += int(s.Sites)
	}

	resp.Alerts = map[string]int{"critical": 0, "warning": 0}
	all, scopedServers, scopedChecks, scopedSites := v.alertArgs()
	counts, err := a.q.OpenAlertCounts(ctx, db.OpenAlertCountsParams{AllSites: all, ServerIds: scopedServers, CheckIds: scopedChecks, SiteIds: scopedSites})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	for _, c := range counts {
		resp.Alerts[c.Severity] = int(c.N)
	}

	groups, err := vulns.FleetVulns(ctx, a.q, vulns.FleetFilter{Scope: v.Scope, Severities: []string{vulns.SeverityCritical, vulns.SeverityHigh}, DirectOnly: true})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	pkgs := map[string]bool{}
	for _, g := range groups {
		if g.Severity == vulns.SeverityCritical {
			resp.Vulns.Critical++
		} else {
			resp.Vulns.High++
		}
		for _, s := range g.Sites {
			pkgs[s.Package+"@"+s.Version] = true
		}
	}
	resp.Vulns.Packages = len(pkgs)
	fixed, err := a.q.FixedVulnStats(ctx, db.FixedVulnStatsParams{
		Since: a.Now().AddDate(0, 0, -30), Severities: []string{vulns.SeverityCritical, vulns.SeverityHigh},
		AllSites: all, SiteIds: scopedSites,
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	resp.Vulns.Fixed30d = int(fixed.Fixed)
	if fixed.Timed > 0 {
		resp.Vulns.MedianFixSeconds = &fixed.MedianSeconds
	}

	fleet, err := vulns.FleetEOL(ctx, a.q, v.Scope, a.Now())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	for _, e := range fleet {
		for _, s := range e.Statuses {
			switch s.Status {
			case vulns.EOLEnded:
				resp.EOL.Ended++
			case vulns.EOLSoon:
				resp.EOL.Soon++
			}
		}
	}

	cs, err := a.q.ListActiveChecks(ctx)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	for _, c := range cs {
		if c.Type != checks.TypeUptime || c.Status == checks.StatusPending || !v.hasCheck(c.ID) {
			continue
		}
		resp.Uptime.Total++
		if c.Status == checks.StatusFail {
			resp.Uptime.Down++
		} else {
			resp.Uptime.Up++
		}
	}

	open, err := a.q.AlertsPage(ctx, db.AlertsPageParams{State: "open", Lim: 10,
		AllSites: all, ServerIds: scopedServers, CheckIds: scopedChecks, SiteIds: scopedSites})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	resp.OpenAlerts, err = a.alertViews(r, open)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *API) servers(w http.ResponseWriter, r *http.Request) {
	v, err := a.view(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	s, err := a.serverSummaries(r, v)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s)
}

func (a *API) server(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	v, ok := a.see(w, r, func(v view) bool { return v.hasServer(id) })
	if !ok {
		return
	}
	srv, err := a.q.GetServer(ctx, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	summaries, err := a.serverSummaries(r, v)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var summary serverSummary
	for _, s := range summaries {
		if s.ID == id {
			summary = s
		}
	}
	sites, err := a.q.ListSites(ctx, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	live := make([]siteRow, 0, len(sites))
	for _, s := range sites {
		if s.GoneAt == nil && v.Has(s.ID) {
			live = append(live, siteRowFrom(s.ID, s.Domains, s.Path, s.Stack, s.FrameworkVersion, s.Runtime, s.ServerID, srv.Name, s.SeenAt))
		}
	}
	latest, err := a.q.LatestMetrics(ctx, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	all, scopedServers, scopedChecks, scopedSites := v.alertArgs()
	open, err := a.q.AlertsForServer(ctx, db.AlertsForServerParams{ServerID: pgInt8(id),
		AllSites: all, ServerIds: scopedServers, CheckIds: scopedChecks, SiteIds: scopedSites})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	alerts, err := a.alertViews(r, open)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	eol, _, err := vulns.ServerEOL(ctx, a.q, v.Scope, id, a.Now()) // OS and OpenSSL
	if err != nil {
		a.fail(w, r, err)
		return
	}
	host := json.RawMessage(srv.Host)
	if len(host) == 0 {
		host = json.RawMessage("null")
	}
	type metric struct {
		Name  string    `json:"name"`
		Tag   string    `json:"tag"`
		Value float64   `json:"value"`
		Time  time.Time `json:"time"`
	}
	ms := make([]metric, len(latest))
	for i, l := range latest {
		ms[i] = metric{l.Name, l.Tag, l.Value, l.Time}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"server":             summary,
		"host":               host,
		"host_at":            srv.HostAt,
		"inventory_warnings": srv.InventoryWarnings,
		"sites":              live,
		"metrics":            ms,
		"alerts":             alerts,
		"eol":                eolViews(eol.Statuses),
	})
}

// serverMetrics: ?names=cpu.usage_pct,load.1&range=24h → per name, points by tag.
func (a *API) serverMetrics(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	if _, ok := a.see(w, r, func(v view) bool { return v.hasServer(id) }); !ok {
		return
	}
	key, since, bucket := rangeParam(r)
	names := strings.Split(r.URL.Query().Get("names"), ",")
	type point struct {
		T     time.Time `json:"t"`
		Tag   string    `json:"tag,omitempty"`
		Value float64   `json:"v"`
	}
	series := map[string][]point{}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || len(series) >= 12 {
			continue
		}
		rows, err := a.q.MetricSeries(r.Context(), db.MetricSeriesParams{Bucket: bucket, ServerID: id, Name: n, Since: a.Now().Add(-since)})
		if err != nil {
			a.fail(w, r, err)
			return
		}
		pts := make([]point, len(rows))
		for i, p := range rows {
			pts[i] = point{p.T, p.Tag, p.Value}
		}
		series[n] = pts
	}
	writeJSON(w, http.StatusOK, map[string]any{"range": key, "bucket": bucket, "series": series})
}

type siteRow struct {
	ID               int64             `json:"id"`
	Name             string            `json:"name"`
	Domains          []string          `json:"domains"`
	Path             string            `json:"path"`
	Stack            string            `json:"stack"`
	FrameworkVersion string            `json:"framework_version"`
	Runtime          map[string]string `json:"runtime"`
	ServerID         int64             `json:"server_id"`
	ServerName       string            `json:"server_name"`
	SeenAt           time.Time         `json:"seen_at"`
	Uptime           string            `json:"uptime"`   // check status for the first domain, "" if none
	SSL              string            `json:"ssl"`      //
	Critical         int               `json:"critical"` // direct critical vulnerabilities
	High             int               `json:"high"`
	Vulns            int               `json:"vulns"` // any severity, transitive included, dev excluded
	EOL              string            `json:"eol"`   // worst EOL status of runtime/framework
	WAF              string            `json:"waf"`   // ModSecurity: off | detection_only | on; "" unknown (sites list only)
}

func nginxLabel(product, version string) string {
	if version == "" || product == "" || product == "nginx" {
		return version
	}
	return product + " " + version
}

// wafMode reads the ModSecurity mode from a site's stored detail (protojson
// of the agent's Site): "WAF_MODE_DETECTION_ONLY" → "detection_only".
func wafMode(detail []byte) string {
	var d struct {
		ModSecurity struct {
			Mode string `json:"mode"`
		} `json:"modsecurity"`
	}
	if json.Unmarshal(detail, &d) != nil {
		return ""
	}
	m := strings.ToLower(strings.TrimPrefix(d.ModSecurity.Mode, "WAF_MODE_"))
	if m == "unspecified" {
		return ""
	}
	return m
}

func siteRowFrom(id int64, domains []string, path, stack, fw string, runtime json.RawMessage, serverID int64, serverName string, seen time.Time) siteRow {
	var rt map[string]string
	json.Unmarshal(runtime, &rt)
	return siteRow{ID: id, Name: vulns.SiteName(domains, path), Domains: domains, Path: path, Stack: stack, FrameworkVersion: fw,
		Runtime: rt, ServerID: serverID, ServerName: serverName, SeenAt: seen}
}

func (a *API) sites(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	v, err := a.view(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	all, ids := v.Args()
	rows, err := a.q.LiveSites(ctx, db.LiveSitesParams{AllSites: all, SiteIds: ids})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	cs, err := a.q.ListActiveChecks(ctx)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	status := map[[2]string]string{}
	for _, c := range cs {
		status[[2]string{c.Type, c.Target}] = c.Status
	}
	// Same as the site page with dev dependencies hidden (its default), so
	// Vulns matches that list; Critical and High are the direct ones, which alert.
	groups, err := vulns.FleetVulns(ctx, a.q, vulns.FleetFilter{Scope: v.Scope})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	crit, high, total := map[int64]int{}, map[int64]int{}, map[int64]int{}
	for _, g := range groups {
		for _, s := range g.Sites {
			total[s.SiteID]++
			if !s.Direct {
				continue
			}
			switch g.Severity {
			case vulns.SeverityCritical:
				crit[s.SiteID]++
			case vulns.SeverityHigh:
				high[s.SiteID]++
			}
		}
	}
	eolBySite, err := a.eolBySite(r, v)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out := make([]siteRow, 0, len(rows))
	for _, s := range rows {
		row := siteRowFrom(s.ID, s.Domains, s.Path, s.Stack, s.FrameworkVersion, s.Runtime, s.ServerID, s.ServerName, s.SeenAt)
		if len(s.Domains) > 0 {
			row.Uptime = status[[2]string{checks.TypeUptime, s.Domains[0]}]
			row.SSL = status[[2]string{checks.TypeSSL, s.Domains[0]}]
		}
		row.Critical, row.High, row.Vulns = crit[s.ID], high[s.ID], total[s.ID]
		row.EOL = worstEOL(eolBySite[s.ID])
		row.WAF = wafMode(s.Detail)
		out = append(out, row)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) eolBySite(r *http.Request, v view) (map[int64][]vulns.Status, error) {
	fleet, err := vulns.FleetEOL(r.Context(), a.q, v.Scope, a.Now())
	if err != nil {
		return nil, err
	}
	out := map[int64][]vulns.Status{}
	for _, e := range fleet {
		if e.SiteID != 0 {
			out[e.SiteID] = e.Statuses
		}
	}
	return out, nil
}

func worstEOL(st []vulns.Status) string {
	order := []string{vulns.EOLEnded, vulns.EOLSoon, vulns.EOLUnknown, vulns.EOLSupported}
	best := ""
	for _, s := range st {
		if best == "" || slices.Index(order, s.Status) < slices.Index(order, best) {
			best = s.Status
		}
	}
	return best
}

type eolView struct {
	Component string     `json:"component"` // "PHP 7.4"
	Product   string     `json:"product"`
	Version   string     `json:"version"`
	Cycle     string     `json:"cycle"`
	Status    string     `json:"status"`
	EOLFrom   *time.Time `json:"eol_from"`
	Latest    string     `json:"latest"`
	Package   string     `json:"package,omitempty"` // distro package: fixes backported, no alert while the OS is supported
}

func eolViews(st []vulns.Status) []eolView {
	out := make([]eolView, len(st))
	for i, s := range st {
		out[i] = eolView{Component: s.Name(), Product: s.Product.Label, Version: s.Version, Cycle: s.Cycle, Status: s.Status, EOLFrom: s.EOLFrom, Latest: s.Latest, Package: s.Package}
	}
	return out
}

func (a *API) site(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	if _, ok := a.see(w, r, func(v view) bool { return v.Has(id) }); !ok {
		return
	}
	ctx := r.Context()
	s, err := a.q.GetSite(ctx, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	row := siteRowFrom(s.ID, s.Domains, s.Path, s.Stack, s.FrameworkVersion, s.Runtime, s.ServerID, s.ServerName, s.SeenAt)

	targets, _ := checks.Targets(s.Domains)
	cs, err := a.q.ChecksForTargets(ctx, nonNil(targets))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	dnsv, err := a.dnsViews(ctx, cs)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	pkgs, err := a.q.ListSitePackages(ctx, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	groups, err := vulns.FleetVulns(ctx, a.q, vulns.FleetFilter{Scope: scope.Sites(id), IncludeDev: true})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	type vulnView struct {
		ID       string   `json:"id"`
		Severity string   `json:"severity"`
		Score    *float64 `json:"score"`
		Summary  string   `json:"summary"`
		URL      string   `json:"url"`
		Package  string   `json:"package"`
		Version  string   `json:"version"`
		FixedIn  []string `json:"fixed_in"`
		Direct   bool     `json:"direct"`
		Dev      bool     `json:"dev"`
	}
	var vs []vulnView
	vulnCount := map[string]int{} // purl-ish key → count, for the package table
	for _, g := range groups {
		for _, af := range g.Sites {
			if af.SiteID != id {
				continue
			}
			v := vulnView{ID: g.Display, Severity: g.Severity, Summary: g.Summary, URL: g.URL, Package: af.Package,
				Version: af.Version, FixedIn: af.FixedIn, Direct: af.Direct, Dev: af.Dev}
			if g.HasScore {
				sc := g.Score
				v.Score = &sc
			}
			vs = append(vs, v)
			vulnCount[af.Package+"@"+af.Version]++
		}
	}
	type pkgView struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		Version   string `json:"version"`
		Direct    bool   `json:"direct"`
		Dev       bool   `json:"dev"`
		Vulns     int    `json:"vulns"`
		// From the registries; direct dependencies only.
		*outdated.Update
	}
	latest, err := a.latestFor(ctx, pkgs)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	pv := make([]pkgView, len(pkgs))
	for i, p := range pkgs {
		pv[i] = pkgView{p.Ecosystem, p.Name, p.Version, p.Direct, p.Dev, vulnCount[p.Name+"@"+p.Version], nil}
		if l, ok := latest[p.Ecosystem+"/"+p.Name]; ok && p.Direct {
			u := outdated.Classify(p.Version, l.Latest, l.ByMajor)
			pv[i].Update = &u
		}
	}
	var rt map[string]string
	json.Unmarshal(s.Runtime, &rt)
	cat, err := vulns.LoadCatalog(ctx, a.q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	// The app's own health, if a framework library reports it.
	type appHealthView struct {
		db.AppHealth
		Stale bool `json:"stale"` // no answer for 5 minutes: the agent stopped polling
	}
	var health *appHealthView
	if h, err := a.q.GetAppHealth(ctx, id); err == nil {
		health = &appHealthView{AppHealth: h, Stale: a.Now().Sub(h.CheckedAt) > 5*time.Minute}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		a.fail(w, r, err)
		return
	}
	var eol []vulns.Status
	for _, c := range vulns.SiteComponents(s.Stack, rt, s.FrameworkVersion) {
		eol = append(eol, cat.Status(c, a.Now()))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"site":       row,
		"gone_at":    s.GoneAt,
		"detail":     json.RawMessage(s.Detail),
		"checks":     cs,
		"dns":        dnsv,
		"packages":   pv,
		"vulns":      nonNilSlice(vs),
		"eol":        eolViews(eol),
		"app_health": health,
	})
}

func (a *API) checkRuns(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	if _, ok := a.see(w, r, func(v view) bool { return v.hasCheck(id) }); !ok {
		return
	}
	key, since, bucket := rangeParam(r)
	rows, err := a.q.CheckRunSeries(r.Context(), db.CheckRunSeriesParams{Bucket: bucket, CheckID: id, Since: a.Now().Add(-since)})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	points := make([]checkRunPoint, len(rows))
	for i, row := range rows {
		points[i] = checkRunPoint{T: row.T, Fails: row.Fails, Runs: row.Runs}
		// Runs without a latency (timeouts, refused connections) don't count;
		// a bucket of only those has none, not 0 ms.
		if row.LatencyRuns > 0 {
			avg := float64(row.LatencySum) / float64(row.LatencyRuns)
			points[i].LatencyMs = &avg
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"range": key, "bucket": bucket, "points": points})
}

type checkRunPoint struct {
	T         time.Time `json:"t"`
	LatencyMs *float64  `json:"latency_ms"`
	Fails     int32     `json:"fails"`
	Runs      int32     `json:"runs"`
}

type alertView struct {
	db.Alert
	Deliveries []deliveryView `json:"deliveries"`
}

type deliveryView struct {
	Channel string     `json:"channel"`
	Event   string     `json:"event"`
	Status  string     `json:"status"`
	Error   string     `json:"error,omitempty"`
	SentAt  *time.Time `json:"sent_at"`
}

func (a *API) alertViews(r *http.Request, list []db.Alert) ([]alertView, error) {
	ids := make([]int64, len(list))
	for i, al := range list {
		ids[i] = al.ID
	}
	dels, err := a.q.DeliveriesForAlerts(r.Context(), ids)
	if err != nil {
		return nil, err
	}
	by := map[int64][]deliveryView{}
	for _, d := range dels {
		by[d.AlertID] = append(by[d.AlertID], deliveryView{d.ChannelName, d.Event, d.Status, d.Error, d.SentAt})
	}
	out := make([]alertView, len(list))
	for i, al := range list {
		out[i] = alertView{Alert: al, Deliveries: nonNilSlice(by[al.ID])}
	}
	return out, nil
}

func (a *API) alerts(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state != "open" && state != "resolved" {
		state = ""
	}
	v, err := a.view(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	all, servers, checks, sites := v.alertArgs()
	list, err := a.q.AlertsPage(r.Context(), db.AlertsPageParams{State: state, Lim: 300,
		AllSites: all, ServerIds: servers, CheckIds: checks, SiteIds: sites})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := a.alertViews(r, list)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// vulns: ?severity=high (lowest shown) &all=1 (transitive + dev too)
// &muted=include (muted sites too, marked).
func (a *API) vulns(w http.ResponseWriter, r *http.Request) {
	order := []string{vulns.SeverityCritical, vulns.SeverityHigh, vulns.SeverityMedium, vulns.SeverityLow, vulns.SeverityUnknown}
	cut := slices.Index(order, r.URL.Query().Get("severity"))
	if cut < 0 {
		cut = 1
	}
	all := r.URL.Query().Get("all") == "1"
	v, err := a.view(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	groups, err := vulns.FleetVulns(r.Context(), a.q, vulns.FleetFilter{
		Scope: v.Scope, Severities: order[:cut+1], DirectOnly: !all, IncludeDev: all,
		IncludeMuted: r.URL.Query().Get("muted") == "include",
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, nonNilSlice(groups))
}

func (a *API) eol(w http.ResponseWriter, r *http.Request) {
	v, err := a.view(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	fleet, err := vulns.FleetEOL(r.Context(), a.q, v.Scope, a.Now())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	type row struct {
		SiteID     int64     `json:"site_id"` // 0: the server's OS
		Site       string    `json:"site"`
		ServerID   int64     `json:"server_id"`
		ServerName string    `json:"server_name"`
		Components []eolView `json:"components"`
	}
	out := make([]row, len(fleet))
	for i, e := range fleet {
		out[i] = row{e.SiteID, e.Site, e.ServerID, e.ServerName, eolViews(e.Statuses)}
	}
	writeJSON(w, http.StatusOK, out)
}

// packages: ?q=lara → matching names; ?name=laravel/framework[&ecosystem=composer] → where it's used.
func (a *API) packages(w http.ResponseWriter, r *http.Request) {
	v, err := a.view(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	all, ids := v.Args()
	q := r.URL.Query()
	if name := q.Get("name"); name != "" {
		rows, err := a.q.PackageUsage(r.Context(), db.PackageUsageParams{Name: name, Ecosystem: q.Get("ecosystem"), AllSites: all, SiteIds: ids})
		if err != nil {
			a.fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, nonNilSlice(rows))
		return
	}
	term := strings.TrimSpace(q.Get("q"))
	if len(term) < 2 {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	rows, err := a.q.SearchPackageNames(r.Context(), db.SearchPackageNamesParams{Q: term, AllSites: all, SiteIds: ids})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, nonNilSlice(rows))
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
