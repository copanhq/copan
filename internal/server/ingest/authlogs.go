// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package ingest

import (
	"context"
	"math"
	"net/netip"
	"time"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/internal/server/db"
)

// Limits on one AuthLogSample: the agent sends at most 5000 lines.
const (
	maxAuthLines   = 20000
	maxAuthMessage = 16 << 10
	maxAuthField   = 1024
	maxAuthCommand = 4096
)

// storeAuthLogs records auth log lines; a line (server, time, id) is stored
// once, so a resent envelope changes nothing. now clamps timestamps from an
// agent whose clock runs ahead.
func storeAuthLogs(ctx context.Context, q *db.Queries, serverID int64, now time.Time, s *agentv1.AuthLogSample) (int, error) {
	p := db.InsertAuthLogsParams{ServerID: serverID}
	n := 0
	for _, l := range s.GetLines() {
		if n >= maxAuthLines {
			break
		}
		t := l.GetTime()
		if t == nil || !t.IsValid() {
			continue
		}
		at := t.AsTime()
		if at.After(now.Add(maxClockSkew)) {
			at = now
		}
		n++
		e := l.GetEvent()
		prio := int16(-1)
		if l.Priority != nil && l.GetPriority() <= 7 {
			prio = int16(l.GetPriority())
		}
		addr := ""
		if a, err := netip.ParseAddr(e.GetRemoteAddr()); err == nil {
			addr = a.WithZone("").Unmap().String()
		}
		p.Times = append(p.Times, at)
		p.Ids = append(p.Ids, int64(l.GetId()))
		p.Idents = append(p.Idents, text(l.GetIdentifier(), 64))
		p.Pids = append(p.Pids, int32(min(l.GetPid(), math.MaxInt32)))
		p.Priorities = append(p.Priorities, prio)
		p.Messages = append(p.Messages, text(l.GetMessage(), maxAuthMessage))
		p.Events = append(p.Events, text(e.GetType(), 64))
		p.Users = append(p.Users, text(e.GetUser(), maxAuthField))
		p.Addrs = append(p.Addrs, addr)
		p.Methods = append(p.Methods, text(e.GetMethod(), 64))
		p.Targets = append(p.Targets, text(e.GetTarget(), maxAuthField))
		p.Commands = append(p.Commands, text(e.GetCommand(), maxAuthCommand))
		p.Details = append(p.Details, text(e.GetDetail(), maxAuthField))
	}
	if n == 0 {
		return 0, nil
	}
	if _, err := q.InsertAuthLogs(ctx, p); err != nil {
		return 0, err
	}
	return n, nil
}
