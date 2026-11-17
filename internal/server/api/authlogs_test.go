// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseAuthQuery(t *testing.T) {
	q, err := parseAuthQuery(`event:failed,sudo user:adm* ip:203.0.113.0/24 program:sshd* "Invalid user" -oracle`)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"ssh_failed", "su_failed", "sudo", "sudo_failed"}; !slices.Equal(q.Events, want) {
		t.Errorf("events = %q, want %q", q.Events, want)
	}
	if !slices.Equal(q.Users, []string{"adm%"}) || !slices.Equal(q.Nets, []string{"203.0.113.0/24"}) || !slices.Equal(q.Idents, []string{"sshd%"}) ||
		!slices.Equal(q.Terms, []string{"%Invalid user%"}) || !slices.Equal(q.Excl, []string{"%oracle%"}) {
		t.Errorf("query = %+v", q)
	}
	for _, bad := range []string{"event:nope", "ip:x", "-user:root", `"open`} {
		if _, err := parseAuthQuery(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
	if q, _ := parseAuthQuery("status:500 host:x"); len(q.Terms) != 2 { // nginx keys are words here
		t.Errorf("nginx keys = %+v", q)
	}
}

func seedAuthLogs(e *env, server int64) {
	now := time.Now()
	e.exec(`INSERT INTO auth_logs (time, server_id, id, identifier, pid, priority, message, event, user_name, remote_addr, method, target, command, detail) VALUES
		($2, $1, 1, 'sshd', 10, 6, 'Accepted publickey for deploy from 203.0.113.7 port 1 ssh2', 'ssh_login', 'deploy', '203.0.113.7', 'publickey', '', '', 'ED25519 SHA256:x'),
		($2, $1, 2, 'sudo', NULL, 5, 'deploy : PWD=/srv ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx', 'sudo', 'deploy', NULL, '', 'root', '/usr/bin/systemctl restart nginx', '/srv'),
		($2, $1, 3, 'sshd', 11, 6, 'Invalid user admin from 198.51.100.4 port 1', 'ssh_failed', 'admin', '198.51.100.4', '', '', '', 'invalid_user'),
		($2, $1, 4, 'sshd', 12, 6, 'Invalid user oracle from 198.51.100.4 port 2', 'ssh_failed', 'oracle', '198.51.100.4', '', '', '', 'invalid_user'),
		($2, $1, 5, 'sshd', 13, 6, 'Failed password for root from 192.0.2.9 port 3 ssh2', 'ssh_failed', 'root', '192.0.2.9', 'password', '', '', 'password'),
		($2, $1, 6, 'useradd', 14, 6, 'new user: name=backup, UID=1001', 'user_created', 'backup', NULL, '', '', '', ''),
		($2, $1, 7, 'systemd-logind', 1, 6, 'New session 5 of user deploy.', '', '', NULL, '', '', '', ''),
		($3, $1, 8, 'sshd', 15, 6, 'Accepted password for root from 192.0.2.9 port 4 ssh2', 'ssh_login', 'root', '192.0.2.9', 'password', '', '', '')`,
		server, now.Add(-time.Minute), now.Add(-48*time.Hour))
}

func TestServerAuth(t *testing.T) {
	e := setup(t)
	server, _ := seedFleet(e)
	seedAuthLogs(e, server)
	c := e.client().login("viewer@example.com")

	var s struct {
		Counts    map[string]int64
		Histogram []struct{ Total, Failed, Logins, Sudo int64 }
		Events    []authEventView
		Failed    []struct {
			RemoteAddr string `json:"remote_addr"`
			Attempts   int64
			Users      []string
		} `json:"failed_sources"`
	}
	c.get(fmt.Sprintf("/servers/%d/auth?range=24h", server), &s)
	if s.Counts["ssh_login"] != 1 || s.Counts["ssh_failed"] != 3 || s.Counts["sudo"] != 1 || s.Counts["user_created"] != 1 {
		t.Errorf("counts = %v (the 2-day-old root login is out of range)", s.Counts)
	}
	var total, failed int64
	for _, h := range s.Histogram {
		total, failed = total+h.Total, failed+h.Failed
	}
	if total != 7 || failed != 3 {
		t.Errorf("histogram total %d failed %d, want 7 and 3", total, failed)
	}
	var types []string
	for _, ev := range s.Events {
		types = append(types, ev.Event)
	}
	slices.Sort(types)
	if !slices.Equal(types, []string{"ssh_login", "sudo", "user_created"}) {
		t.Errorf("recent events = %q: failed attempts are grouped, not listed", types)
	}
	if len(s.Failed) != 2 || s.Failed[0].RemoteAddr != "198.51.100.4" || s.Failed[0].Attempts != 2 || !slices.Equal(s.Failed[0].Users, []string{"admin", "oracle"}) {
		t.Errorf("failed sources = %+v", s.Failed)
	}

	var page struct {
		Total int64
		Lines []struct {
			ID, Identifier, Event, User, Message string
			PID                                  *int32
		}
		Next *string
	}
	c.get(fmt.Sprintf("/servers/%d/auth/logs?range=7d&q=%s", server, "event:login"), &page)
	if page.Total != 2 || len(page.Lines) != 2 || page.Lines[0].User != "deploy" || page.Lines[1].User != "root" {
		t.Errorf("event:login = %+v", page)
	}
	c.get(fmt.Sprintf("/servers/%d/auth/logs?range=24h&limit=2&q=%s", server, "program:sshd%20-oracle"), &page)
	if page.Total != 3 || len(page.Lines) != 2 || page.Next == nil || page.Lines[0].PID == nil {
		t.Fatalf("program:sshd -oracle = %+v", page)
	}
	next := *page.Next
	c.get(fmt.Sprintf("/servers/%d/auth/logs?range=24h&limit=2&q=%s&before=%s", server, "program:sshd%20-oracle", strings.ReplaceAll(next, "+", "%2B")), &page)
	if len(page.Lines) != 1 || page.Next != nil {
		t.Errorf("second page = %+v", page)
	}
	if code, _ := c.do("GET", fmt.Sprintf("/servers/%d/auth/logs?q=event:nope", server), nil); code != 400 {
		t.Errorf("bad query: %d", code)
	}
}

func TestAuthLogsNeedTheWholeFleet(t *testing.T) {
	e := setup(t)
	f := seedTwoClients(e)
	seedAuthLogs(e, f.serverA)
	e.scoped = []int64{f.siteA}
	e.user("scoped-admin@example.com", "admin")
	c := e.client().login("scoped-admin@example.com")
	for route, class := range routeClasses {
		if class != "fleet" {
			continue
		}
		path := strings.Replace(strings.TrimPrefix(route, "GET "), "{id}", fmt.Sprint(f.serverA), 1)
		if code, body := c.do("GET", path, nil); code != 403 || strings.Contains(string(body), "deploy") {
			t.Errorf("scoped admin GET %s: %d %s, want 403", path, code, body)
		}
		if code, body := e.client().login("viewer@example.com").do("GET", path, nil); code != 200 || !strings.Contains(string(body), "deploy") {
			t.Errorf("unscoped viewer GET %s: %d %s", path, code, body)
		}
	}
}
