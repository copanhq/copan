// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package ingest

import (
	"context"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/internal/server/db"
)

// Limits on one NginxLogSample. The agent sends ~2 MiB of lines per sample
// (some thousands of lines) and a minute or two of traffic per vhost; a
// backlog after an outage is split over many envelopes.
const (
	maxNginxTraffic = 20000
	maxNginxLines   = 100000
	maxNginxLine    = 16 << 10
	maxNginxField   = 2048
	maxNginxVHost   = 253
)

// storeNginxLogs records traffic minutes and log lines. Both are idempotent:
// a minute replaces its row, a line (server, time, id) is stored once. now
// clamps timestamps from an agent whose clock runs ahead.
func storeNginxLogs(ctx context.Context, q *db.Queries, serverID int64, now time.Time, s *agentv1.NginxLogSample) (stored int, err error) {
	ts := func(t *timestamppb.Timestamp) (time.Time, bool) {
		if t == nil || !t.IsValid() {
			return time.Time{}, false
		}
		v := t.AsTime()
		if v.After(now.Add(maxClockSkew)) {
			v = now
		}
		return v, true
	}

	for _, t := range s.GetTraffic()[:min(len(s.GetTraffic()), maxNginxTraffic)] {
		minute, ok := ts(t.GetMinute())
		if !ok || t.GetRequests() == 0 {
			continue
		}
		p := db.UpsertNginxTrafficParams{
			Time: minute.Truncate(time.Minute), ServerID: serverID, Vhost: text(t.GetVhost(), maxNginxVHost),
			Requests: i32(t.GetRequests()), Status2xx: i32(t.GetStatus_2Xx()), Status3xx: i32(t.GetStatus_3Xx()),
			Status4xx: i32(t.GetStatus_4Xx()), Status5xx: i32(t.GetStatus_5Xx()), Bytes: int64(min(t.GetBytes(), math.MaxInt64)),
		}
		if l := t.GetRequestTime(); l.GetCount() > 0 {
			p.RtCount, p.RtP50, p.RtP95, p.RtP99 = pgtype.Int4{Int32: i32(l.GetCount()), Valid: true}, f4(l.GetP50Ms()), f4(l.GetP95Ms()), f4(l.GetP99Ms())
		}
		if l := t.GetUpstreamTime(); l.GetCount() > 0 {
			p.UrtCount, p.UrtP50, p.UrtP95, p.UrtP99 = pgtype.Int4{Int32: i32(l.GetCount()), Valid: true}, f4(l.GetP50Ms()), f4(l.GetP95Ms()), f4(l.GetP99Ms())
		}
		if err := q.UpsertNginxTraffic(ctx, p); err != nil {
			return stored, err
		}
		stored++
	}

	p := db.InsertNginxLogsParams{ServerID: serverID}
	n := 0
	for _, f := range s.GetFiles() {
		kind := ""
		switch f.GetKind() {
		case agentv1.NginxLogKind_NGINX_LOG_KIND_ACCESS:
			kind = "access"
		case agentv1.NginxLogKind_NGINX_LOG_KIND_ERROR:
			kind = "error"
		default:
			continue
		}
		file := text(f.GetPath(), maxNginxField)
		for _, l := range f.GetLines() {
			if n >= maxNginxLines {
				break
			}
			at, ok := ts(l.GetTime())
			if !ok {
				continue
			}
			n++
			p.Times = append(p.Times, at)
			p.Ids = append(p.Ids, int64(l.GetId()))
			p.Kinds = append(p.Kinds, kind)
			p.Files = append(p.Files, file)
			p.Vhosts = append(p.Vhosts, text(l.GetVhost(), maxNginxVHost))
			addr := ""
			if a, err := netip.ParseAddr(l.GetRemoteAddr()); err == nil {
				addr = a.WithZone("").Unmap().String() // inet takes no zone
			}
			p.Addrs = append(p.Addrs, addr)
			p.Methods = append(p.Methods, text(l.GetMethod(), 32))
			p.Uris = append(p.Uris, text(l.GetUri(), maxNginxField))
			status := int16(0)
			if st := l.GetStatus(); st >= 100 && st <= 999 {
				status = int16(st)
			}
			p.Statuses = append(p.Statuses, status)
			b := int64(-1)
			if l.Bytes != nil {
				b = int64(min(l.GetBytes(), math.MaxInt64))
			}
			p.Bytes = append(p.Bytes, b)
			p.RequestMs = append(p.RequestMs, ms(l.RequestTimeMs))
			p.UpstreamMs = append(p.UpstreamMs, ms(l.UpstreamTimeMs))
			p.Levels = append(p.Levels, text(l.GetLevel(), 16))
			p.Messages = append(p.Messages, text(l.GetMessage(), maxNginxField))
			p.Lines = append(p.Lines, text(l.GetText(), maxNginxLine))
		}
	}
	if n > 0 {
		if _, err := q.InsertNginxLogs(ctx, p); err != nil {
			return stored, err
		}
	}
	return stored + n, nil
}

// text makes an agent string fit a Postgres text: no NUL (proto already
// guarantees valid UTF-8), at most n bytes.
func text(s string, n int) string {
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return strings.ReplaceAll(s, "\x00", "")
}

// ms is a duration for InsertNginxLogs: -1 for none.
func ms(v *float64) float32 {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) || *v < 0 {
		return -1
	}
	return float32(min(*v, math.MaxFloat32))
}

func i32(v uint64) int32 { return int32(min(v, math.MaxInt32)) }

func f4(v float64) pgtype.Float4 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return pgtype.Float4{}
	}
	return pgtype.Float4{Float32: float32(min(v, math.MaxFloat32)), Valid: true}
}
