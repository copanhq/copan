// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package ingest

import (
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
)

func authEnv(at time.Time, s *agentv1.AuthLogSample) *agentv1.Envelope {
	return &agentv1.Envelope{Id: newID(at), CollectedAt: timestamppb.New(at), Payload: &agentv1.Envelope_AuthLogs{AuthLogs: s}}
}

func TestAuthLogs(t *testing.T) {
	h := newHarness(t)
	c, id := h.enrolled("web-01")
	at := t0.Add(time.Minute)
	six, zero := uint32(6), uint32(0)
	sample := &agentv1.AuthLogSample{Skipped: 4, Lines: []*agentv1.AuthLogLine{
		{Id: 1, Time: timestamppb.New(at), Identifier: "sshd", Pid: 812, Priority: &six,
			Message: "Accepted publickey for deploy from 203.0.113.7 port 1 ssh2: ED25519 SHA256:x",
			Event:   &agentv1.AuthEvent{Type: "ssh_login", User: "deploy", RemoteAddr: "203.0.113.7", Method: "publickey", Detail: "ED25519 SHA256:x"}},
		{Id: 1<<63 + 7, Time: timestamppb.New(at), Identifier: "sudo", Priority: &zero, Message: "deploy : COMMAND=/usr/bin/id\x00",
			Event: &agentv1.AuthEvent{Type: "sudo", User: "deploy", Target: "root", Command: "/usr/bin/id", RemoteAddr: "not-an-ip"}},
		{Id: 3, Time: timestamppb.New(at), Identifier: "systemd-logind", Message: "New session 5 of user deploy."}, // no event, no pid, no priority
		{Id: 4, Message: "no time"}, // dropped
		{Id: 5, Time: timestamppb.New(time.Now().Add(time.Hour)), Identifier: "sshd", Message: "agent clock ahead"},
	}}
	h.report(c, authEnv(at, sample))
	h.report(c, authEnv(at.Add(time.Second), sample)) // not committed by the agent: sent again

	if n := h.count("SELECT count(*) FROM auth_logs WHERE server_id = $1", id); n != 4 {
		t.Errorf("rows = %d, want 4 (a resent line is stored once, one without a time dropped)", n)
	}
	if n := h.count(`SELECT count(*) FROM auth_logs WHERE server_id = $1 AND id = 1 AND event = 'ssh_login' AND user_name = 'deploy'
		AND remote_addr = '203.0.113.7' AND method = 'publickey' AND pid = 812 AND priority = 6 AND detail = 'ED25519 SHA256:x'`, id); n != 1 {
		t.Error("ssh_login line not stored with its fields")
	}
	if n := h.count(`SELECT count(*) FROM auth_logs WHERE server_id = $1 AND id < 0 AND priority = 0 AND remote_addr IS NULL
		AND message = 'deploy : COMMAND=/usr/bin/id' AND command = '/usr/bin/id' AND target = 'root'`, id); n != 1 {
		t.Error("sudo line: id over 2^63, priority 0, bad address, NUL")
	}
	if n := h.count(`SELECT count(*) FROM auth_logs WHERE server_id = $1 AND id = 3 AND event = '' AND pid IS NULL AND priority IS NULL`, id); n != 1 {
		t.Error("line without event, pid or priority")
	}
	if n := h.count(`SELECT count(*) FROM auth_logs WHERE server_id = $1 AND id = 5 AND time < $2`, id, time.Now().Add(maxClockSkew)); n != 1 {
		t.Error("future time not clamped")
	}
}
