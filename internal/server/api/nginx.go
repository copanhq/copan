// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/copanhq/copan/internal/server/db"
)

// Searches scan raw lines; a query that matches little over 30 days reads
// a lot. Past this the request fails instead of tying up a connection.
const logSearchTimeout = 30 * time.Second

// vhostScope is which vhosts of server id the request may see: all of them
// for a user who sees the whole fleet, else the domains of the user's sites
// on that server (a server block is named by its first server_name, which
// is one of its site's domains).
func (a *API) vhostScope(r *http.Request, v view, id int64) (all bool, allowed []string, err error) {
	if v.IsAll() {
		return true, []string{}, nil
	}
	_, ids := v.Args()
	sites, err := a.q.ScopedSites(r.Context(), ids)
	if err != nil {
		return false, nil, err
	}
	allowed = []string{}
	for _, s := range sites {
		if s.ServerID == id {
			for _, d := range s.Domains {
				allowed = append(allowed, strings.ToLower(d))
			}
		}
	}
	return false, allowed, nil
}

// serverNginx is the server page's traffic section: requests per minute by
// status class and latency percentiles from the access logs, per vhost
// totals, and error_log messages, for the range picked. ?vhost= limits the
// series and messages to one vhost.
func (a *API) serverNginx(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	v, ok := a.see(w, r, func(v view) bool { return v.hasServer(id) })
	if !ok {
		return
	}
	all, allowed, err := a.vhostScope(r, v, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	ctx := r.Context()
	key, since, bucket := rangeParam(r)
	from := a.Now().Add(-since)
	vhosts := []string{}
	if vh := r.URL.Query().Get("vhost"); vh != "" {
		vhosts = append(vhosts, vh)
	}
	rows, err := a.q.NginxTrafficSeries(ctx, db.NginxTrafficSeriesParams{
		Bucket: bucket, ServerID: id, Since: from, AllVhosts: all, Allowed: allowed, Vhosts: vhosts})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	hosts, err := a.q.NginxVHosts(ctx, db.NginxVHostsParams{ServerID: id, Since: from, AllVhosts: all, Allowed: allowed})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	errs, err := a.q.NginxErrorGroups(ctx, db.NginxErrorGroupsParams{ServerID: id, Since: from, Levels: errorLevels[4:],
		AllVhosts: all, Allowed: allowed, Vhosts: vhosts, Lim: 50})
	if err != nil {
		a.fail(w, r, err)
		return
	}

	// Rates per minute: a bucket of 15 minutes with 300 requests is 20/min.
	// Minutes without requests have no row, so dividing by the rows would
	// overstate quiet hosts; the bucket length is the honest divisor.
	perMin := bucketMinutes(bucket)
	type point struct {
		T        time.Time `json:"t"`
		Requests float64   `json:"requests"` // per minute, all statuses
		S2xx     float64   `json:"s2xx"`
		S3xx     float64   `json:"s3xx"`
		S4xx     float64   `json:"s4xx"`
		S5xx     float64   `json:"s5xx"`
		Bytes    int64     `json:"bytes"`
		RtP50    *float64  `json:"rt_p50"` // ms; null: the log format has no $request_time
		RtP95    *float64  `json:"rt_p95"`
		RtP99    *float64  `json:"rt_p99"`
		UrtP50   *float64  `json:"urt_p50"` // ms; null: no proxied requests or no $upstream_response_time
		UrtP95   *float64  `json:"urt_p95"`
		UrtP99   *float64  `json:"urt_p99"`
	}
	rate := func(n int64) float64 { return float64(int64(float64(n)/perMin*100+0.5)) / 100 }
	pts := make([]point, len(rows))
	var total, fives, bytes int64
	for i, p := range rows {
		total += p.Requests
		fives += p.Status5xx
		bytes += p.Bytes
		pts[i] = point{
			T: p.T, Requests: rate(p.Requests), S2xx: rate(p.Status2xx), S3xx: rate(p.Status3xx), S4xx: rate(p.Status4xx), S5xx: rate(p.Status5xx),
			Bytes: p.Bytes,
			RtP50: avg(p.RtP50Sum, p.RtCount), RtP95: avg(p.RtP95Sum, p.RtCount), RtP99: avg(p.RtP99Sum, p.RtCount),
			UrtP50: avg(p.UrtP50Sum, p.UrtCount), UrtP95: avg(p.UrtP95Sum, p.UrtCount), UrtP99: avg(p.UrtP99Sum, p.UrtCount),
		}
	}
	type vhost struct {
		VHost      string    `json:"vhost"`
		Requests   int64     `json:"requests"`
		S4xx       int64     `json:"s4xx"`
		S5xx       int64     `json:"s5xx"`
		Bytes      int64     `json:"bytes"`
		RtP95      *float64  `json:"rt_p95"`
		LastMinute time.Time `json:"last_minute"`
	}
	vs := make([]vhost, len(hosts))
	for i, h := range hosts {
		vs[i] = vhost{h.Vhost, h.Requests, h.Status4xx, h.Status5xx, h.Bytes, avg(h.RtP95Sum, h.RtCount), h.LastMinute}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"range": key, "bucket": bucket, "points": pts,
		"requests": total, "status_5xx": fives, "bytes": bytes,
		"vhosts": vs, "errors": errs,
	})
}

// Top clients: how many IPs overall, and per response status.
const (
	topIPs          = 10
	topIPsPerStatus = 10
)

// serverNginxIPs is the busiest client addresses in a server's access logs
// over ?range= (raw lines are kept 30 days, so longer ranges see 30 days):
// overall, and for every response status the busiest clients that got it.
// ?vhost= limits to one vhost.
func (a *API) serverNginxIPs(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	v, ok := a.see(w, r, func(v view) bool { return v.hasServer(id) })
	if !ok {
		return
	}
	all, allowed, err := a.vhostScope(r, v, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	key, since, _ := rangeParam(r)
	until := a.Now()
	from := until.Add(-since)
	vhosts := []string{}
	if vh := r.URL.Query().Get("vhost"); vh != "" {
		vhosts = append(vhosts, vh)
	}

	// Both queries group raw lines; over 30 days of a busy server that is
	// a lot of rows, so they share the log search's time limit.
	ctx, cancel := context.WithTimeout(r.Context(), logSearchTimeout)
	defer cancel()
	ips, err := a.q.NginxTopIPs(ctx, db.NginxTopIPsParams{ServerID: id, Since: from, Until: until,
		AllVhosts: all, Allowed: allowed, Vhosts: vhosts, Lim: topIPs})
	if err != nil {
		a.searchFailed(w, r, ctx, err)
		return
	}
	rows, err := a.q.NginxTopIPsByStatus(ctx, db.NginxTopIPsByStatusParams{PerStatus: topIPsPerStatus, ServerID: id,
		Since: from, Until: until, AllVhosts: all, Allowed: allowed, Vhosts: vhosts})
	if err != nil {
		a.searchFailed(w, r, ctx, err)
		return
	}

	type client struct {
		IP       string    `json:"ip"`
		Requests int64     `json:"requests"`
		LastAt   time.Time `json:"last_at"`
	}
	type status struct {
		Status   int32    `json:"status"`
		Requests int64    `json:"requests"` // every request with this status
		Clients  int64    `json:"clients"`  // distinct addresses that got it
		IPs      []client `json:"ips"`      // the busiest of them
	}
	statuses := []status{}
	for _, x := range rows {
		if n := len(statuses); n == 0 || statuses[n-1].Status != x.Status {
			statuses = append(statuses, status{Status: x.Status, Requests: x.StatusRequests, Clients: x.StatusIps, IPs: []client{}})
		}
		s := &statuses[len(statuses)-1]
		s.IPs = append(s.IPs, client{x.Ip, x.Requests, x.LastAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"range": key, "from": from, "to": until, "ips": ips, "statuses": statuses})
}

// avg is a weighted sum over n, to 0.1 ms; nil when there was nothing.
func avg(sum float64, n int64) *float64 {
	if n == 0 {
		return nil
	}
	v := float64(int64(sum/float64(n)*10+0.5)) / 10
	return &v
}

// serverNginxLogs searches a server's log lines: ?q= (logQuery syntax),
// ?range= or ?from=&to= (RFC 3339), ?before= (the previous page's next),
// ?limit= (default 100, at most 500). The first page also has a histogram
// of all matches over the range.
func (a *API) serverNginxLogs(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	v, ok := a.see(w, r, func(v view) bool { return v.hasServer(id) })
	if !ok {
		return
	}
	all, allowed, err := a.vhostScope(r, v, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	qs := r.URL.Query()
	lq, err := parseLogQuery(qs.Get("q"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	key, since, bucket := rangeParam(r)
	until := a.Now()
	from := until.Add(-since)
	if f, t := qs.Get("from"), qs.Get("to"); f != "" || t != "" {
		var ferr, terr error
		if f != "" {
			from, ferr = time.Parse(time.RFC3339Nano, f)
		}
		if t != "" {
			until, terr = time.Parse(time.RFC3339Nano, t)
		}
		if ferr != nil || terr != nil || !from.Before(until) {
			writeError(w, http.StatusBadRequest, "from and to: RFC 3339 times, from before to")
			return
		}
		key, bucket = "", bucketFor(until.Sub(from))
	}
	limit := 100
	if l, err := strconv.Atoi(qs.Get("limit")); err == nil && l > 0 {
		limit = min(l, 500)
	}
	var beforeT *time.Time
	var beforeID pgtype.Int8
	if b := qs.Get("before"); b != "" {
		ts, idS, _ := strings.Cut(b, ",")
		t, terr := time.Parse(time.RFC3339Nano, ts)
		n, nerr := strconv.ParseInt(idS, 10, 64)
		if terr != nil || nerr != nil {
			writeError(w, http.StatusBadRequest, "before: the next value of the previous page")
			return
		}
		beforeT, beforeID = &t, pgtype.Int8{Int64: n, Valid: true}
	}
	f4 := func(p *float32) pgtype.Float4 {
		if p == nil {
			return pgtype.Float4{}
		}
		return pgtype.Float4{Float32: *p, Valid: true}
	}

	ctx, cancel := context.WithTimeout(r.Context(), logSearchTimeout)
	defer cancel()
	rows, err := a.q.SearchNginxLogs(ctx, db.SearchNginxLogsParams{
		ServerID: id, Since: from, Until: until, AllVhosts: all, Allowed: allowed,
		Kind: lq.Kind, Vhosts: lq.VHosts, Statuses: lq.Statuses, Methods: lq.Methods, Nets: lq.Nets,
		Uris: lq.URIs, Levels: lq.Levels, Files: lq.Files, MinMs: f4(lq.MinMS), MaxMs: f4(lq.MaxMS),
		Terms: lq.Terms, Excl: lq.Excl, BeforeTime: beforeT, BeforeID: beforeID, Lim: int32(limit + 1),
	})
	if err != nil {
		a.searchFailed(w, r, ctx, err)
		return
	}
	type line struct {
		Time       time.Time `json:"time"`
		ID         string    `json:"id"` // int64: a JS number can't hold it
		Kind       string    `json:"kind"`
		File       string    `json:"file"`
		VHost      string    `json:"vhost"`
		RemoteAddr string    `json:"remote_addr"`
		Method     string    `json:"method"`
		URI        string    `json:"uri"`
		Status     *int16    `json:"status"`
		Bytes      *int64    `json:"bytes"`
		RequestMS  *float32  `json:"request_ms"`
		UpstreamMS *float32  `json:"upstream_ms"`
		Level      string    `json:"level"`
		Message    string    `json:"message"`
		Line       string    `json:"line"`
	}
	var next *string
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[limit-1]
		n := fmt.Sprintf("%s,%d", last.Time.Format(time.RFC3339Nano), last.ID)
		next = &n
	}
	out := make([]line, len(rows))
	for i, x := range rows {
		l := line{Time: x.Time, ID: strconv.FormatInt(x.ID, 10), Kind: x.Kind, File: x.File, VHost: x.Vhost,
			RemoteAddr: x.RemoteAddr, Method: x.Method, URI: x.Uri, Level: x.Level, Message: x.Message, Line: x.Line}
		if x.Status.Valid {
			l.Status = &x.Status.Int16
		}
		if x.Bytes.Valid {
			l.Bytes = &x.Bytes.Int64
		}
		if x.RequestMs.Valid {
			l.RequestMS = &x.RequestMs.Float32
		}
		if x.UpstreamMs.Valid {
			l.UpstreamMS = &x.UpstreamMs.Float32
		}
		out[i] = l
	}
	resp := map[string]any{"range": key, "bucket": bucket, "from": from, "to": until, "lines": out, "next": next}
	if beforeT == nil {
		hist, err := a.q.NginxLogHistogram(ctx, db.NginxLogHistogramParams{
			Bucket: bucket, ServerID: id, Since: from, Until: until, AllVhosts: all, Allowed: allowed,
			Kind: lq.Kind, Vhosts: lq.VHosts, Statuses: lq.Statuses, Methods: lq.Methods, Nets: lq.Nets,
			Uris: lq.URIs, Levels: lq.Levels, Files: lq.Files, MinMs: f4(lq.MinMS), MaxMs: f4(lq.MaxMS),
			Terms: lq.Terms, Excl: lq.Excl,
		})
		if err != nil {
			a.searchFailed(w, r, ctx, err)
			return
		}
		var n int64
		for _, h := range hist {
			n += h.Total
		}
		resp["histogram"], resp["total"] = hist, n
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *API) searchFailed(w http.ResponseWriter, r *http.Request, ctx context.Context, err error) {
	if ctx.Err() != nil && r.Context().Err() == nil {
		writeError(w, http.StatusGatewayTimeout, "the search took too long; narrow the time range or add filters (host:, status:, kind:)")
		return
	}
	a.fail(w, r, err)
}

// bucketFor picks the histogram bucket of the shortest preset range that
// covers d.
func bucketFor(d time.Duration) string {
	keys := make([]string, 0, len(ranges))
	for k := range ranges {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return int(ranges[a].since - ranges[b].since) })
	for _, k := range keys {
		if d <= ranges[k].since {
			return ranges[k].bucket
		}
	}
	return ranges[keys[len(keys)-1]].bucket
}

// bucketMinutes is the length of a time_bucket interval ("15 minutes",
// "2 hours", "1 day") in minutes.
func bucketMinutes(bucket string) float64 {
	f := strings.Fields(bucket)
	if len(f) != 2 {
		return 1
	}
	n, err := strconv.ParseFloat(f[0], 64)
	if err != nil || n <= 0 {
		return 1
	}
	switch strings.TrimSuffix(f[1], "s") {
	case "hour":
		n *= 60
	case "day":
		n *= 24 * 60
	}
	return n
}
