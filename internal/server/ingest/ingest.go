// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package ingest implements AgentService: agent enrollment and Report, which
// stores metrics, host snapshots and inventories.
//
// Every Report is idempotent: the agent resends whatever it didn't see in
// accepted_ids, so each envelope is recorded once (ingested_envelopes) and
// snapshots only ever move forward in collected_at.
package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/gen/copan/agent/v1/agentv1connect"
	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/rollout"
	"github.com/copanhq/copan/internal/server/vulns"
)

// An agent clock this far ahead is wrong; its timestamps are clamped to now
// (rejecting would make the agent drop the data).
const maxClockSkew = 10 * time.Minute

type Service struct {
	agentv1connect.UnimplementedAgentServiceHandler

	pool    *pgxpool.Pool
	log     *slog.Logger
	now     func() time.Time
	rollout *rollout.Service
}

func New(pool *pgxpool.Pool, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{pool: pool, log: log, now: time.Now, rollout: rollout.New(pool, log)}
}

// Register exchanges a one-time enrollment token for a long-lived server token.
func (s *Service) Register(ctx context.Context, req *agentv1.RegisterRequest) (*agentv1.RegisterResponse, error) {
	enroll := req.GetEnrollToken()
	if !strings.HasPrefix(enroll, EnrollPrefix) {
		return nil, connect.NewError(connect.CodeUnauthenticated, "not an enrollment token")
	}
	token := NewToken(TokenPrefix)
	errBad := errors.New("bad enrollment")
	var serverID int64

	err := db.InTx(ctx, s.pool, func(q *db.Queries, _ pgx.Tx) error {
		e, err := q.LockEnrollment(ctx, HashToken(enroll))
		if errors.Is(err, pgx.ErrNoRows) {
			return errBad
		}
		if err != nil {
			return err
		}
		now := s.now()
		if e.UsedAt != nil || !now.Before(e.ExpiresAt) {
			return errBad
		}
		serverID = e.ServerID
		if err := q.UseEnrollment(ctx, db.UseEnrollmentParams{UsedAt: &now, TokenHash: HashToken(enroll)}); err != nil {
			return err
		}
		return q.SetServerToken(ctx, db.SetServerTokenParams{
			ID: e.ServerID, TokenHash: HashToken(token), MachineID: req.GetMachineId(), Hostname: req.GetHostname(),
		})
	})
	switch {
	case errors.Is(err, errBad):
		s.log.Warn("enrollment rejected", "hostname", req.GetHostname(), "machine_id", req.GetMachineId())
		return nil, connect.NewError(connect.CodeUnauthenticated, "enrollment token is unknown, used or expired; create a new one")
	case err != nil:
		s.log.Error("register failed", "err", err)
		return nil, connect.NewError(connect.CodeUnavailable, "register failed")
	}
	s.log.Info("server enrolled", "server_id", serverID, "hostname", req.GetHostname(), "machine_id", req.GetMachineId())
	return &agentv1.RegisterResponse{Token: token}, nil
}

// Report stores a batch of envelopes in one transaction and acknowledges all
// of them, including ones it had already stored (retries).
func (s *Service) Report(ctx context.Context, req *agentv1.ReportRequest) (*agentv1.ReportResponse, error) {
	srv, ok := serverFrom(ctx)
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, "not authenticated")
	}
	now := s.now()
	for _, e := range req.GetEnvelopes() {
		if e.GetId() == "" || e.GetCollectedAt() == nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, "envelope without id or collected_at")
		}
	}

	accepted := make([]string, 0, len(req.GetEnvelopes()))
	var stats struct{ metrics, hosts, inventories, health, logs, auth, dup, unknown int }
	err := db.InTx(ctx, s.pool, func(q *db.Queries, _ pgx.Tx) error {
		var rows []db.InsertMetricsParams
		for _, e := range req.GetEnvelopes() {
			n, err := q.RecordEnvelope(ctx, db.RecordEnvelopeParams{ServerID: srv.ID, EnvelopeID: e.GetId()})
			if err != nil {
				return err
			}
			accepted = append(accepted, e.GetId())
			if n == 0 {
				stats.dup++
				continue
			}
			at := e.GetCollectedAt().AsTime()
			if at.After(now.Add(maxClockSkew)) {
				at = now
			}
			switch p := e.GetPayload().(type) {
			case *agentv1.Envelope_Metrics:
				rows = appendMetrics(rows, srv.ID, at, p.Metrics)
				stats.metrics++
			case *agentv1.Envelope_Host:
				if err := storeHost(ctx, q, srv.ID, at, p.Host); err != nil {
					return fmt.Errorf("host: %w", err)
				}
				stats.hosts++
			case *agentv1.Envelope_Inventory:
				if err := storeInventory(ctx, q, srv.ID, at, p.Inventory); err != nil {
					return fmt.Errorf("inventory: %w", err)
				}
				stats.inventories++
			case *agentv1.Envelope_AppHealth:
				n, err := storeAppHealth(ctx, q, srv.ID, at, p.AppHealth)
				if err != nil {
					return fmt.Errorf("app health: %w", err)
				}
				stats.health += n
			case *agentv1.Envelope_NginxLogs:
				n, err := storeNginxLogs(ctx, q, srv.ID, now, p.NginxLogs)
				if err != nil {
					return fmt.Errorf("nginx logs: %w", err)
				}
				stats.logs += n
			case *agentv1.Envelope_AuthLogs:
				n, err := storeAuthLogs(ctx, q, srv.ID, now, p.AuthLogs)
				if err != nil {
					return fmt.Errorf("auth logs: %w", err)
				}
				stats.auth += n
			default:
				// A payload type from a newer agent: acknowledge it so it
				// doesn't block the agent's queue; the server can't use it yet.
				stats.unknown++
			}
		}
		if len(rows) > 0 {
			if _, err := q.InsertMetrics(ctx, rows); err != nil {
				return fmt.Errorf("metrics: %w", err)
			}
		}
		return q.TouchServer(ctx, db.TouchServerParams{
			ID: srv.ID, SeenAt: &now, AgentVersion: req.GetAgentVersion(), MachineID: req.GetMachineId(),
		})
	})
	if err != nil {
		s.log.Error("report failed", "server_id", srv.ID, "err", err)
		return nil, connect.NewError(connect.CodeUnavailable, "storing the report failed; retry")
	}
	if stats.unknown > 0 {
		s.log.Warn("unknown payload types acknowledged; is the agent newer than the server?", "server_id", srv.ID, "count", stats.unknown)
	}
	s.log.Debug("report", "server_id", srv.ID, "envelopes", len(accepted), "metrics", stats.metrics,
		"hosts", stats.hosts, "inventories", stats.inventories, "app_health", stats.health, "nginx_logs", stats.logs, "auth_logs", stats.auth, "duplicates", stats.dup)
	resp := &agentv1.ReportResponse{AcceptedIds: accepted, ServerTime: timestamppb.New(now)}
	// Self-update: after the data is stored, so a rollout problem never
	// costs the agent its report.
	if u, err := s.rollout.Report(ctx, srv.ID, req.GetAgentVersion(), req.GetUpdateStatus()); err != nil {
		s.log.Error("agent update rollout", "server_id", srv.ID, "err", err)
	} else if u != nil {
		resp.Instructions = &agentv1.Instructions{Update: u}
	}
	return resp, nil
}

func appendMetrics(rows []db.InsertMetricsParams, serverID int64, at time.Time, s *agentv1.MetricsSample) []db.InsertMetricsParams {
	for _, m := range s.GetMetrics() {
		if m.GetName() == "" || math.IsNaN(m.GetValue()) || math.IsInf(m.GetValue(), 0) {
			continue
		}
		rows = append(rows, db.InsertMetricsParams{Time: at, ServerID: serverID, Name: m.GetName(), Tag: m.GetTag(), Value: m.GetValue()})
	}
	return rows
}

func storeHost(ctx context.Context, q *db.Queries, serverID int64, at time.Time, h *agentv1.Host) error {
	raw, err := protojson.Marshal(h)
	if err != nil {
		return err
	}
	_, err = q.UpdateServerHost(ctx, db.UpdateServerHostParams{ID: serverID, Host: raw, HostAt: &at, Hostname: h.GetHostname()})
	return err // 0 rows: an older snapshot than what's stored; nothing to do
}

func storeInventory(ctx context.Context, q *db.Queries, serverID int64, at time.Time, inv *agentv1.Inventory) error {
	n, err := q.UpdateServerInventory(ctx, db.UpdateServerInventoryParams{
		ID: serverID, Warnings: nonNil(inv.GetWarnings()), InventoryAt: &at,
	})
	if err != nil || n == 0 {
		return err // n == 0: a newer inventory is already stored; this one is stale
	}

	existing, err := q.LockServerSites(ctx, serverID)
	if err != nil {
		return err
	}
	byKey := make(map[string]db.LockServerSitesRow, len(existing))
	for _, e := range existing {
		byKey[e.Key] = e
	}

	keep := make([]string, 0, len(inv.GetSites()))
	for _, site := range inv.GetSites() {
		key := siteKey(site)
		if containsStr(keep, key) {
			continue // the agent never sends duplicates; don't let one break the batch
		}
		keep = append(keep, key)

		old, had := byKey[key]
		runtime, err := json.Marshal(nonNilMap(site.GetRuntime()))
		if err != nil {
			return err
		}
		detail, err := siteDetail(site)
		if err != nil {
			return err
		}
		siteID, err := q.UpsertSite(ctx, db.UpsertSiteParams{
			ServerID: serverID, Key: key,
			Domains: nonNil(site.GetDomains()), Patterns: nonNil(site.GetPatterns()),
			Path: site.GetPath(), Stack: enumName(site.GetStack(), "STACK_"), Runtime: runtime,
			FrameworkVersion: site.GetFrameworkVersion(), LockHash: site.GetLockHash(),
			Detail: detail, SeenAt: at,
		})
		if err != nil {
			return err
		}

		if had && old.LockHash == site.GetLockHash() {
			continue // dependencies unchanged: skip the heaviest write
		}
		var deployID int64 // 0: not a deploy (new site, or a lock hash appeared or vanished)
		if had && old.LockHash != "" && site.GetLockHash() != "" {
			if deployID, err = q.InsertDeploy(ctx, db.InsertDeployParams{
				SiteID: siteID, DetectedAt: at, OldHash: old.LockHash, NewHash: site.GetLockHash(),
			}); err != nil {
				return err
			}
		}
		if err := replacePackages(ctx, q, siteID, deployID, site.GetPackages()); err != nil {
			return err
		}
	}

	if _, err = q.MarkSitesGone(ctx, db.MarkSitesGoneParams{ServerID: serverID, At: &at, Keep: keep}); err != nil {
		return err
	}
	// Whole server, not only changed lock files: sites that left or came
	// back change exposure too. A few set-based statements per inventory.
	_, _, err = vulns.Reconcile(ctx, q, serverID, at)
	return err
}

// replacePackages swaps a site's package set. With a deployID it also
// records the difference to the previous set in deploy_changes; the previous
// set exists nowhere else once it is deleted.
func replacePackages(ctx context.Context, q *db.Queries, siteID, deployID int64, pkgs []*agentv1.Package) error {
	prev, err := q.DeleteSitePackages(ctx, siteID)
	if err != nil {
		return err
	}
	link, err := upsertPackages(ctx, q, siteID, pkgs)
	if err != nil {
		return err
	}
	if len(link.PackageIds) > 0 {
		if err := q.InsertSitePackages(ctx, link); err != nil {
			return err
		}
	}
	if deployID == 0 {
		return nil
	}
	if ch := packageChanges(deployID, prev, link); len(ch.PackageIds) > 0 {
		return q.InsertDeployChanges(ctx, ch)
	}
	return nil
}

// upsertPackages stores the PURLs and returns the site_packages rows to link.
func upsertPackages(ctx context.Context, q *db.Queries, siteID int64, pkgs []*agentv1.Package) (db.InsertSitePackagesParams, error) {
	link := db.InsertSitePackagesParams{SiteID: siteID}
	// One row per PURL: ON CONFLICT DO UPDATE fails if a statement touches a row twice.
	type flags struct{ direct, dev bool }
	seen := make(map[string]flags, len(pkgs))
	var up db.UpsertPackagesParams
	for _, p := range pkgs {
		purl := p.GetPurl()
		if purl == "" {
			continue
		}
		if f, ok := seen[purl]; ok {
			seen[purl] = flags{f.direct || p.GetDirect(), f.dev && p.GetDev()}
			continue
		}
		seen[purl] = flags{p.GetDirect(), p.GetDev()}
		up.Purls = append(up.Purls, purl)
		up.Ecosystems = append(up.Ecosystems, enumName(p.GetEcosystem(), "ECOSYSTEM_"))
		up.Names = append(up.Names, p.GetName())
		up.Versions = append(up.Versions, p.GetVersion())
	}
	if len(up.Purls) == 0 {
		return link, nil
	}
	rows, err := q.UpsertPackages(ctx, up)
	if err != nil {
		return link, err
	}
	for _, r := range rows {
		f := seen[r.Purl]
		link.PackageIds = append(link.PackageIds, r.ID)
		link.Direct = append(link.Direct, f.direct)
		link.Dev = append(link.Dev, f.dev)
	}
	return link, nil
}

// packageChanges diffs the previous and new package sets by package id
// (one id per PURL, so a version bump is a removal plus an addition). A
// package in both sets is unchanged even if its direct/dev flags moved.
func packageChanges(deployID int64, prev []db.DeleteSitePackagesRow, cur db.InsertSitePackagesParams) db.InsertDeployChangesParams {
	ch := db.InsertDeployChangesParams{DeployID: deployID}
	add := func(id int64, change string, direct, dev bool) {
		ch.PackageIds = append(ch.PackageIds, id)
		ch.Changes = append(ch.Changes, change)
		ch.Direct = append(ch.Direct, direct)
		ch.Dev = append(ch.Dev, dev)
	}
	inCur := make(map[int64]bool, len(cur.PackageIds))
	for _, id := range cur.PackageIds {
		inCur[id] = true
	}
	inPrev := make(map[int64]bool, len(prev))
	for _, p := range prev {
		inPrev[p.PackageID] = true
		if !inCur[p.PackageID] {
			add(p.PackageID, "removed", p.Direct, p.Dev)
		}
	}
	for i, id := range cur.PackageIds {
		if !inPrev[id] {
			add(id, "added", cur.Direct[i], cur.Dev[i])
		}
	}
	return ch
}

// siteKey is a site's identity within a server; it must not change between
// inventories. Path-less sites (proxy-only, unresolved) are identified by
// their first name and first backend, as the agent groups them.
func siteKey(s *agentv1.Site) string {
	if s.GetPath() != "" {
		return s.GetPath()
	}
	name := ""
	if d := s.GetDomains(); len(d) > 0 {
		name = d[0]
	} else if p := s.GetPatterns(); len(p) > 0 {
		name = p[0]
	}
	backend := ""
	if b := s.GetBackends(); len(b) > 0 {
		backend = b[0].GetAddr()
	}
	return "nopath:" + name + "|" + backend
}

// siteDetail is everything not stored in its own column.
func siteDetail(s *agentv1.Site) ([]byte, error) {
	d := proto.CloneOf(s)
	d.Domains, d.Patterns, d.Path, d.Stack, d.Runtime = nil, nil, "", 0, nil
	d.FrameworkVersion, d.LockHash, d.Packages = "", "", nil
	return protojson.Marshal(d)
}

// enumName turns STACK_LARAVEL into "laravel". An enum value this server
// doesn't know (newer agent) is stored as its number.
func enumName(e protoreflect.Enum, prefix string) string {
	if v := e.Descriptor().Values().ByNumber(e.Number()); v != nil {
		return strings.ToLower(strings.TrimPrefix(string(v.Name()), prefix))
	}
	return fmt.Sprint(int32(e.Number()))
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func containsStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
