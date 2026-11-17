// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package queue

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
)

var t0 = time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

func id(at time.Time) string { return ulid.MustNew(ulid.Timestamp(at), rand.Reader).String() }

func metricsEnv(at time.Time, pad int) *agentv1.Envelope {
	return &agentv1.Envelope{Id: id(at), CollectedAt: timestamppb.New(at), Payload: &agentv1.Envelope_Metrics{
		Metrics: &agentv1.MetricsSample{Warnings: []string{string(bytes.Repeat([]byte("x"), pad))}},
	}}
}

func hostEnv(at time.Time) *agentv1.Envelope {
	return &agentv1.Envelope{Id: id(at), CollectedAt: timestamppb.New(at), Payload: &agentv1.Envelope_Host{Host: &agentv1.Host{Hostname: "h"}}}
}

func invEnv(at time.Time) *agentv1.Envelope {
	return &agentv1.Envelope{Id: id(at), CollectedAt: timestamppb.New(at), Payload: &agentv1.Envelope_Inventory{Inventory: &agentv1.Inventory{}}}
}

func open(t *testing.T, dir string, opts Options) *Queue {
	t.Helper()
	if opts.Now == nil {
		opts.Now = func() time.Time { return t0.Add(time.Hour) }
	}
	q, err := Open(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func ids(envs []*agentv1.Envelope) []string {
	out := make([]string, len(envs))
	for i, e := range envs {
		out[i] = e.GetId()
	}
	return out
}

func mustPut(t *testing.T, q *Queue, envs ...*agentv1.Envelope) []string {
	t.Helper()
	for _, e := range envs {
		if err := q.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	return ids(envs)
}

func TestOrderPeekAck(t *testing.T) {
	q := open(t, t.TempDir(), Options{})
	// Put out of order: send order follows the ULID time, not Put order.
	c, a, b := metricsEnv(t0.Add(2*time.Second), 0), hostEnv(t0), invEnv(t0.Add(time.Second))
	mustPut(t, q, c, a, b)

	got, _ := q.Peek(10, 1<<20)
	if want := []string{a.Id, b.Id, c.Id}; !slices.Equal(ids(got), want) {
		t.Fatalf("order = %v, want %v", ids(got), want)
	}
	if got[0].GetHost().GetHostname() != "h" {
		t.Errorf("payload lost: %v", got[0])
	}

	if got, _ := q.Peek(2, 1<<20); len(got) != 2 {
		t.Errorf("max not applied: %d", len(got))
	}
	if err := q.Ack([]string{a.Id, "01UNKNOWNUNKNOWNUNKNOWNUNK"}); err != nil {
		t.Fatal(err)
	}
	got, _ = q.Peek(10, 1<<20)
	if want := []string{b.Id, c.Id}; !slices.Equal(ids(got), want) {
		t.Errorf("after ack = %v, want %v", ids(got), want)
	}
	if s := q.Stats(); s.Len != 2 || s.Bytes <= 0 {
		t.Errorf("stats = %+v", s)
	}
}

func TestPeekMaxBytesAlwaysOne(t *testing.T) {
	q := open(t, t.TempDir(), Options{})
	mustPut(t, q, metricsEnv(t0, 5000), metricsEnv(t0.Add(time.Second), 10))
	got, _ := q.Peek(10, 100)
	if len(got) != 1 {
		t.Errorf("got %d envelopes; a single oversized one must still be returned, alone", len(got))
	}
}

func TestReopen(t *testing.T) {
	dir := t.TempDir()
	q := open(t, dir, Options{})
	want := mustPut(t, q, hostEnv(t0), metricsEnv(t0.Add(time.Second), 0))

	// Crash leftovers: a temp file and a foreign file.
	os.WriteFile(filepath.Join(dir, tmpPrefix+"123"), []byte("half"), 0o600)
	os.WriteFile(filepath.Join(dir, "README"), []byte("not ours"), 0o600)

	q2 := open(t, dir, Options{})
	got, _ := q2.Peek(10, 1<<20)
	if !slices.Equal(ids(got), want) {
		t.Errorf("after reopen = %v, want %v", ids(got), want)
	}
	if _, err := os.Stat(filepath.Join(dir, tmpPrefix+"123")); !os.IsNotExist(err) {
		t.Error("temp file from a crash not removed")
	}
	if _, err := os.Stat(filepath.Join(dir, "README")); err != nil {
		t.Error("foreign file removed")
	}
	select {
	case <-q2.Notify():
	default:
		t.Error("reopened non-empty queue must signal the sender")
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %v", fi.Mode().Perm())
	}
}

func TestCorruptFileDropped(t *testing.T) {
	dir := t.TempDir()
	q := open(t, dir, Options{})
	good := mustPut(t, q, metricsEnv(t0.Add(time.Second), 0))
	bad := id(t0)
	os.WriteFile(filepath.Join(dir, bad+".m.pb"), []byte{0xff, 0xff, 0xff}, 0o600)

	q = open(t, dir, Options{})
	got, _ := q.Peek(10, 1<<20)
	if !slices.Equal(ids(got), good) || q.Stats().Dropped != 1 {
		t.Errorf("got %v, stats %+v", ids(got), q.Stats())
	}
	if _, err := os.Stat(filepath.Join(dir, bad+".m.pb")); !os.IsNotExist(err) {
		t.Error("corrupt file still on disk")
	}
}

func TestMaxBytesDropsMetricsFirst(t *testing.T) {
	q := open(t, t.TempDir(), Options{MaxBytes: 3000})
	oldHost, newHost := hostEnv(t0), hostEnv(t0.Add(time.Minute))
	inv := invEnv(t0.Add(time.Second))
	mustPut(t, q, oldHost, inv)
	var ms []*agentv1.Envelope
	for i := range 6 {
		ms = append(ms, metricsEnv(t0.Add(time.Duration(2+i)*time.Second), 900))
	}
	mustPut(t, q, ms...)
	mustPut(t, q, newHost)

	got, _ := q.Peek(100, 1<<20)
	have := ids(got)
	if !slices.Contains(have, inv.Id) || !slices.Contains(have, newHost.Id) {
		t.Errorf("latest snapshots dropped: %v", have)
	}
	if slices.Contains(have, ms[0].Id) || !slices.Contains(have, ms[5].Id) {
		t.Errorf("must drop the oldest metrics first: %v", have)
	}
	if s := q.Stats(); s.Bytes > 3000 || s.Dropped == 0 {
		t.Errorf("stats = %+v", s)
	}

	// Only snapshots left over the limit: superseded ones go, the latest stay.
	q = open(t, t.TempDir(), Options{MaxBytes: 1})
	a, b, c := hostEnv(t0), hostEnv(t0.Add(time.Second)), invEnv(t0.Add(2*time.Second))
	mustPut(t, q, a, b, c)
	got, _ = q.Peek(10, 1<<20)
	if want := []string{b.Id, c.Id}; !slices.Equal(ids(got), want) {
		t.Errorf("got %v, want latest host + inventory %v", ids(got), want)
	}
}

func TestMaxAge(t *testing.T) {
	now := t0.Add(8 * 24 * time.Hour)
	q := open(t, t.TempDir(), Options{Now: func() time.Time { return now }})
	oldM, oldH := metricsEnv(t0, 0), hostEnv(t0)
	freshM := metricsEnv(now.Add(-time.Hour), 0)
	mustPut(t, q, oldM, oldH, freshM)

	got, _ := q.Peek(10, 1<<20)
	if want := []string{oldH.Id, freshM.Id}; !slices.Equal(ids(got), want) {
		t.Errorf("got %v, want %v (old metrics dropped, latest host kept even if old)", ids(got), want)
	}
}

func TestPutRejects(t *testing.T) {
	q := open(t, t.TempDir(), Options{})
	if err := q.Put(&agentv1.Envelope{Id: "not-a-ulid", Payload: &agentv1.Envelope_Host{Host: &agentv1.Host{}}}); err == nil {
		t.Error("non-ULID id accepted")
	}
	if err := q.Put(&agentv1.Envelope{Id: id(t0)}); err == nil {
		t.Error("envelope without payload accepted")
	}
	e := hostEnv(t0)
	mustPut(t, q, e, e) // duplicate Put is idempotent
	if s := q.Stats(); s.Len != 1 {
		t.Errorf("duplicate put: %+v", s)
	}
}

func TestNotifyCoalesces(t *testing.T) {
	q := open(t, t.TempDir(), Options{})
	mustPut(t, q, hostEnv(t0), hostEnv(t0.Add(time.Second)))
	<-q.Notify()
	select {
	case <-q.Notify():
		t.Error("notify must coalesce: one pending signal at most")
	default:
	}
}

// Every payload the agent sends goes through the queue: a new Envelope
// payload needs a kind here, or Put rejects it at runtime.
func TestEveryPayloadKind(t *testing.T) {
	payloads := (&agentv1.Envelope{}).ProtoReflect().Descriptor().Oneofs().ByName("payload").Fields()
	if payloads.Len() != 6 {
		t.Errorf("Envelope has %d payload types: give each a queue kind, then update this count", payloads.Len())
	}
	dir := t.TempDir()
	q := open(t, dir, Options{})
	health := &agentv1.Envelope{Id: id(t0), CollectedAt: timestamppb.New(t0), Payload: &agentv1.Envelope_AppHealth{
		AppHealth: &agentv1.AppHealthSample{Sites: []*agentv1.AppHealth{{Domain: "shop.example.com", Status: agentv1.HealthStatus_HEALTH_STATUS_OK}}},
	}}
	logs := &agentv1.Envelope{Id: id(t0.Add(4 * time.Second)), CollectedAt: timestamppb.New(t0), Payload: &agentv1.Envelope_NginxLogs{
		NginxLogs: &agentv1.NginxLogSample{Traffic: []*agentv1.NginxTraffic{{Vhost: "shop.example.com", Requests: 3}}},
	}}
	auth := &agentv1.Envelope{Id: id(t0.Add(5 * time.Second)), CollectedAt: timestamppb.New(t0), Payload: &agentv1.Envelope_AuthLogs{
		AuthLogs: &agentv1.AuthLogSample{Lines: []*agentv1.AuthLogLine{{Id: 1, Identifier: "sshd", Message: "Accepted publickey for deploy"}}},
	}}
	want := mustPut(t, q, metricsEnv(t0.Add(time.Second), 0), hostEnv(t0.Add(2*time.Second)), invEnv(t0.Add(3*time.Second)), health, logs, auth)
	got, _ := open(t, dir, Options{}).Peek(10, 1<<20) // through the disk
	gotIDs := ids(got)
	slices.Sort(gotIDs)
	slices.Sort(want)
	if !slices.Equal(gotIDs, want) {
		t.Fatalf("after reopen = %v, want %v", gotIDs, want)
	}
	for _, e := range got {
		if e.GetId() == health.GetId() && e.GetAppHealth().GetSites()[0].GetDomain() != "shop.example.com" {
			t.Errorf("app health read back as %v", e)
		}
		if e.GetId() == auth.GetId() && e.GetAuthLogs().GetLines()[0].GetIdentifier() != "sshd" {
			t.Errorf("auth logs read back as %v", e)
		}
	}
}
