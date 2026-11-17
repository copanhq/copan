// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package ingest

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/internal/server/db"
)

func logsEnv(at time.Time, s *agentv1.NginxLogSample) *agentv1.Envelope {
	return &agentv1.Envelope{Id: newID(at), CollectedAt: timestamppb.New(at), Payload: &agentv1.Envelope_NginxLogs{NginxLogs: s}}
}

func TestNginxLogs(t *testing.T) {
	h := newHarness(t)
	c, id := h.enrolled("web-01")
	ctx := context.Background()

	m0 := t0.Add(time.Minute)
	rt, ut := 1520.5, 1500.0
	b := uint64(512)
	sample := &agentv1.NginxLogSample{
		Traffic: []*agentv1.NginxTraffic{
			{Vhost: "shop.example.com", Minute: timestamppb.New(m0), Requests: 100, Status_2Xx: 90, Status_4Xx: 5, Status_5Xx: 5,
				Bytes: 1 << 20, RequestTime: &agentv1.Latency{Count: 100, P50Ms: 12, P95Ms: 80, P99Ms: 1500}},
			{Vhost: "shop.example.com", Minute: timestamppb.New(m0.Add(time.Minute)), Requests: 10, Status_2Xx: 10}, // no latency
			{Vhost: "_", Minute: timestamppb.New(m0), Requests: 3, Status_4Xx: 3},
		},
		Files: []*agentv1.NginxLogFile{
			{Path: "/var/log/nginx/shop.access.log", Kind: agentv1.NginxLogKind_NGINX_LOG_KIND_ACCESS, Lines: []*agentv1.NginxLogLine{
				{Id: 1, Time: timestamppb.New(m0.Add(5 * time.Second)), Text: `203.0.113.7 "POST /checkout?x=1" 502`, Vhost: "shop.example.com",
					RemoteAddr: "203.0.113.7", Method: "POST", Uri: "/checkout?x=1", Status: 502, Bytes: &b, RequestTimeMs: &rt, UpstreamTimeMs: &ut},
				{Id: 2, Time: timestamppb.New(m0), Text: "garbage\x00", Vhost: "shop.example.com", RemoteAddr: "unix:"}, // unparsed
				{Id: 1<<63 + 5, Time: timestamppb.New(m0), Text: "ipv6", RemoteAddr: "fe80::1%eth0", Status: 200},
			}},
			{Path: "/var/log/nginx/error.log", Kind: agentv1.NginxLogKind_NGINX_LOG_KIND_ERROR, Lines: []*agentv1.NginxLogLine{
				{Id: 3, Time: timestamppb.New(m0), Text: "2026/11/17 [error] connect() failed", Level: "error", Message: "connect() failed", Vhost: "shop.example.com"},
			}},
			{Path: "/x", Lines: []*agentv1.NginxLogLine{{Id: 4, Time: timestamppb.New(m0), Text: "no kind"}}}, // dropped
		},
	}
	h.report(c, logsEnv(m0.Add(2*time.Minute), sample))
	// The agent crashed before saving its offsets: the same data in a new envelope.
	h.report(c, logsEnv(m0.Add(3*time.Minute), sample))

	if n := h.count("SELECT count(*) FROM nginx_traffic WHERE server_id = $1", id); n != 3 {
		t.Errorf("traffic rows = %d, want 3 (a resent minute replaces itself)", n)
	}
	if n := h.count("SELECT count(*) FROM nginx_logs WHERE server_id = $1", id); n != 4 {
		t.Errorf("log rows = %d, want 4 (a resent line is stored once)", n)
	}
	if n := h.count(`SELECT count(*) FROM nginx_logs WHERE server_id = $1 AND id = 1 AND status = 502 AND bytes = 512
		AND remote_addr = '203.0.113.7' AND uri = '/checkout?x=1' AND request_ms = 1520.5 AND upstream_ms = 1500`, id); n != 1 {
		t.Errorf("access line not stored with its fields")
	}
	if n := h.count(`SELECT count(*) FROM nginx_logs WHERE server_id = $1 AND id = 2 AND status IS NULL AND bytes IS NULL
		AND remote_addr IS NULL AND request_ms IS NULL AND line = 'garbage'`, id); n != 1 {
		t.Errorf("unparsed line: absent values must be NULL, NUL stripped")
	}
	if n := h.count(`SELECT count(*) FROM nginx_logs WHERE server_id = $1 AND remote_addr = 'fe80::1' AND id < 0`, id); n != 1 {
		t.Errorf("ipv6 with zone / id over int64")
	}

	rows, err := h.q.NginxTrafficSeries(ctx, db.NginxTrafficSeriesParams{Bucket: "1 hour", ServerID: id, Since: t0, AllVhosts: true, Allowed: []string{}, Vhosts: []string{"shop.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Requests != 110 || rows[0].Status5xx != 5 || rows[0].RtCount != 100 || rows[0].RtP99Sum != 150000 {
		t.Errorf("series = %+v", rows)
	}

	// Old data lands in compressed chunks: a late resend must still work.
	h.exec("SELECT compress_chunk(c) FROM show_chunks('nginx_traffic') c")
	h.exec("SELECT compress_chunk(c) FROM show_chunks('nginx_logs') c")
	h.report(c, logsEnv(m0.Add(4*time.Minute), sample))
	if n := h.count("SELECT count(*) FROM nginx_traffic WHERE server_id = $1", id); n != 3 {
		t.Errorf("after compression: traffic rows = %d", n)
	}
	if n := h.count("SELECT count(*) FROM nginx_logs WHERE server_id = $1", id); n != 4 {
		t.Errorf("after compression: log rows = %d", n)
	}
}
