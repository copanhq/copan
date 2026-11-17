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

// authEvents are the event types agents report (package authlog).
var authEvents = []string{
	"ssh_login", "ssh_failed", "sudo", "sudo_failed", "su", "su_failed",
	"user_created", "user_deleted", "user_modified", "password_changed",
	"group_created", "group_deleted", "group_member_added", "group_member_removed",
}

// authEventGroups are shorthands for event: filters.
var authEventGroups = map[string][]string{
	"failed":   {"ssh_failed", "sudo_failed", "su_failed"},
	"login":    {"ssh_login", "su"},
	"accounts": {"user_created", "user_deleted", "user_modified", "password_changed", "group_created", "group_deleted", "group_member_added", "group_member_removed"},
}

// authQuery is a parsed auth log search, in the shape SearchAuthLogs takes.
//
// Syntax, as for nginx logs: words and "quoted phrases" match anywhere in
// "program: message" (case insensitive), -word excludes; filters:
//
//	event:ssh_login  event:failed  event:accounts   (comma-separated: alternatives)
//	user:deploy  user:adm*         (who logged in, ran sudo, was created; for ssh_failed the name tried)
//	ip:203.0.113.7  ip:10.0.0.0/8  (SSH client)
//	program:sudo  program:sshd*    (the syslog identifier)
type authQuery struct {
	Events, Users, Nets, Idents, Terms, Excl []string
}

var authFilterKeys = map[string]bool{"event": true, "type": true, "user": true, "ip": true, "program": true, "ident": true}

func parseAuthQuery(s string) (authQuery, error) {
	q := authQuery{Events: []string{}, Users: []string{}, Nets: []string{}, Idents: []string{}, Terms: []string{}, Excl: []string{}}
	toks, err := tokenize(s)
	if err != nil {
		return q, err
	}
	if len(toks) > maxQueryTerms {
		return q, fmt.Errorf("too many terms (%d, at most %d)", len(toks), maxQueryTerms)
	}
	for _, t := range toks {
		key, val, isKV := "", t.text, false
		if !t.quoted {
			if k, v, ok := strings.Cut(t.text, ":"); ok && v != "" && authFilterKeys[strings.ToLower(k)] {
				key, val, isKV = strings.ToLower(k), v, true
			}
		}
		if !isKV {
			p := "%" + likeEscape(t.text) + "%"
			if t.neg {
				q.Excl = append(q.Excl, p)
			} else {
				q.Terms = append(q.Terms, p)
			}
			continue
		}
		if t.neg {
			return q, fmt.Errorf("-%s: only words can be excluded, not filters", t.text)
		}
		for v := range strings.SplitSeq(val, ",") {
			if v == "" {
				continue
			}
			switch key {
			case "event", "type":
				v = strings.ToLower(v)
				switch {
				case authEventGroups[v] != nil:
					q.Events = append(q.Events, authEventGroups[v]...)
				case slices.Contains(authEvents, v):
					q.Events = append(q.Events, v)
				default:
					return q, fmt.Errorf("event:%s: one of failed, login, accounts, %s", v, strings.Join(authEvents, ", "))
				}
			case "user":
				q.Users = append(q.Users, globPattern(v, false))
			case "ip":
				p, err := ipFilter(v)
				if err != nil {
					return q, err
				}
				q.Nets = append(q.Nets, p)
			case "program", "ident":
				q.Idents = append(q.Idents, globPattern(v, false))
			}
		}
	}
	slices.Sort(q.Events)
	q.Events = slices.Compact(q.Events)
	return q, nil
}

// authAccess: auth logs are the whole server's (other teams' sudo
// commands, every login), so only a user who sees the whole fleet gets them.
func (a *API) authAccess(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, ok := idParam(w, r)
	if !ok {
		return 0, false
	}
	v, err := a.view(r)
	if err != nil {
		a.fail(w, r, err)
		return 0, false
	}
	if !v.IsAll() {
		writeError(w, http.StatusForbidden, "auth logs are not available to users limited to some sites")
		return 0, false
	}
	return id, true
}

type authEventView struct {
	Time       time.Time `json:"time"`
	ID         string    `json:"id"`
	Identifier string    `json:"identifier"`
	Event      string    `json:"event"`
	User       string    `json:"user"`
	RemoteAddr string    `json:"remote_addr"`
	Method     string    `json:"method"`
	Target     string    `json:"target"`
	Command    string    `json:"command"`
	Detail     string    `json:"detail"`
}

// serverAuth is the server page's auth section for ?range=: events by
// type, lines per bucket, the latest access events and the addresses with
// the most failed SSH attempts.
func (a *API) serverAuth(w http.ResponseWriter, r *http.Request) {
	id, ok := a.authAccess(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	key, since, bucket := rangeParam(r)
	now := a.Now()
	from := now.Add(-since)
	counts, err := a.q.AuthEventCounts(ctx, db.AuthEventCountsParams{ServerID: id, Since: from})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	hist, err := a.q.AuthLogHistogram(ctx, db.AuthLogHistogramParams{Bucket: bucket, ServerID: id, Since: from, Until: now,
		Events: []string{}, Users: []string{}, Nets: []string{}, Idents: []string{}, Terms: []string{}, Excl: []string{}})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	recent, err := a.q.AuthRecentEvents(ctx, db.AuthRecentEventsParams{ServerID: id, Since: from, Lim: 50})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	sources, err := a.q.AuthFailedSources(ctx, db.AuthFailedSourcesParams{ServerID: id, Since: from, Lim: 10})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	byType := map[string]int64{}
	for _, c := range counts {
		byType[c.Event] = c.Count
	}
	events := make([]authEventView, len(recent))
	for i, e := range recent {
		events[i] = authEventView{Time: e.Time, ID: strconv.FormatInt(e.ID, 10), Identifier: e.Identifier, Event: e.Event, User: e.UserName,
			RemoteAddr: e.RemoteAddr, Method: e.Method, Target: e.Target, Command: e.Command, Detail: e.Detail}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"range": key, "bucket": bucket, "counts": byType, "histogram": hist, "events": events, "failed_sources": sources,
	})
}

// serverAuthLogs searches a server's auth log lines: ?q= (authQuery
// syntax), ?range= or ?from=&to=, ?before=, ?limit=; like serverNginxLogs.
func (a *API) serverAuthLogs(w http.ResponseWriter, r *http.Request) {
	id, ok := a.authAccess(w, r)
	if !ok {
		return
	}
	qs := r.URL.Query()
	aq, err := parseAuthQuery(qs.Get("q"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	key, from, until, bucket, ok := logWindow(w, r, a.Now())
	if !ok {
		return
	}
	limit, beforeT, beforeID, ok := logPage(w, r)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), logSearchTimeout)
	defer cancel()
	rows, err := a.q.SearchAuthLogs(ctx, db.SearchAuthLogsParams{
		ServerID: id, Since: from, Until: until, Events: aq.Events, Users: aq.Users, Nets: aq.Nets, Idents: aq.Idents,
		Terms: aq.Terms, Excl: aq.Excl, BeforeTime: beforeT, BeforeID: beforeID, Lim: int32(limit + 1),
	})
	if err != nil {
		a.searchFailed(w, r, ctx, err)
		return
	}
	type line struct {
		authEventView
		PID      *int32 `json:"pid"`
		Priority *int16 `json:"priority"`
		Message  string `json:"message"`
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
		l := line{authEventView: authEventView{Time: x.Time, ID: strconv.FormatInt(x.ID, 10), Identifier: x.Identifier, Event: x.Event,
			User: x.UserName, RemoteAddr: x.RemoteAddr, Method: x.Method, Target: x.Target, Command: x.Command, Detail: x.Detail},
			Message: x.Message}
		if x.Pid.Valid {
			l.PID = &x.Pid.Int32
		}
		if x.Priority.Valid {
			l.Priority = &x.Priority.Int16
		}
		out[i] = l
	}
	resp := map[string]any{"range": key, "bucket": bucket, "from": from, "to": until, "lines": out, "next": next}
	if beforeT == nil {
		hist, err := a.q.AuthLogHistogram(ctx, db.AuthLogHistogramParams{Bucket: bucket, ServerID: id, Since: from, Until: until,
			Events: aq.Events, Users: aq.Users, Nets: aq.Nets, Idents: aq.Idents, Terms: aq.Terms, Excl: aq.Excl})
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

// logWindow reads ?range= or ?from=&to= (RFC 3339) of a log search.
func logWindow(w http.ResponseWriter, r *http.Request, now time.Time) (key string, from, until time.Time, bucket string, ok bool) {
	key, since, bucket := rangeParam(r)
	until = now
	from = until.Add(-since)
	qs := r.URL.Query()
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
			return "", from, until, "", false
		}
		key, bucket = "", bucketFor(until.Sub(from))
	}
	return key, from, until, bucket, true
}

// logPage reads ?limit= (default 100, at most 500) and ?before= (the
// previous page's next: "time,id").
func logPage(w http.ResponseWriter, r *http.Request) (limit int, beforeT *time.Time, beforeID pgtype.Int8, ok bool) {
	qs := r.URL.Query()
	limit = 100
	if l, err := strconv.Atoi(qs.Get("limit")); err == nil && l > 0 {
		limit = min(l, 500)
	}
	if b := qs.Get("before"); b != "" {
		ts, idS, _ := strings.Cut(b, ",")
		t, terr := time.Parse(time.RFC3339Nano, ts)
		n, nerr := strconv.ParseInt(idS, 10, 64)
		if terr != nil || nerr != nil {
			writeError(w, http.StatusBadRequest, "before: the next value of the previous page")
			return 0, nil, beforeID, false
		}
		beforeT, beforeID = &t, pgtype.Int8{Int64: n, Valid: true}
	}
	return limit, beforeT, beforeID, true
}
