// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package vulns

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/copanhq/copan/internal/server/db"
)

type SyncResult struct {
	Packages   int // package versions asked about
	Affected   int // of those, with at least one vulnerability
	Advisories int // advisory details fetched (new or modified)
}

// Syncer refreshes package_vulns from OSV. Packages are deduplicated across
// the fleet by PURL already (packages table), so 60 sites on the same
// Laravel version cost one query.
type Syncer struct {
	Pool *pgxpool.Pool
	OSV  *OSV
	Log  *slog.Logger
	// Recheck is how old a check may be before asking again; default 24h.
	Recheck time.Duration
	// Concurrency for advisory detail fetches; default 4 (be polite to OSV).
	Concurrency int
}

// Sync checks every package version not checked within Recheck.
func (s *Syncer) Sync(ctx context.Context) (SyncResult, error) {
	recheck := s.Recheck
	if recheck <= 0 {
		recheck = 24 * time.Hour
	}
	if s.Log == nil {
		s.Log = slog.Default()
	}
	q := db.New(s.Pool)
	var total SyncResult
	for {
		pkgs, err := q.PackagesToCheck(ctx, db.PackagesToCheckParams{Before: ptr(time.Now().Add(-recheck)), Lim: osvBatchMax})
		if err != nil || len(pkgs) == 0 {
			return total, err
		}
		r, err := s.syncBatch(ctx, q, pkgs)
		total.Packages += r.Packages
		total.Affected += r.Affected
		total.Advisories += r.Advisories
		if err != nil {
			return total, err
		}
		if len(pkgs) < osvBatchMax {
			return total, nil
		}
	}
}

func (s *Syncer) syncBatch(ctx context.Context, q *db.Queries, pkgs []db.PackagesToCheckRow) (SyncResult, error) {
	res := SyncResult{Packages: len(pkgs)}
	// OSV can't match branch versions (dev-main); mark them checked so they
	// don't block the queue, with no vulnerabilities.
	var query []db.PackagesToCheckRow
	var skipped []int64
	for _, p := range pkgs {
		if queryable(p.Version) {
			query = append(query, p)
		} else {
			skipped = append(skipped, p.ID)
		}
	}
	if len(skipped) > 0 {
		if err := q.MarkPackagesChecked(ctx, db.MarkPackagesCheckedParams{Ids: skipped, At: ptr(time.Now())}); err != nil {
			return res, err
		}
	}
	if len(query) == 0 {
		return res, nil
	}

	purls := make([]string, len(query))
	for i, p := range query {
		purls[i] = p.Purl
	}
	refs, err := s.OSV.QueryBatch(ctx, purls)
	if err != nil {
		return res, err
	}

	// Advisory details are needed for advisories we don't have or that
	// changed, and for any advisory newly linked to a package version (its
	// fixed versions are per package).
	pkgIDs := make([]int64, len(query))
	for i, p := range query {
		pkgIDs[i] = p.ID
	}
	pairs, err := q.ListPackageVulnPairs(ctx, pkgIDs)
	if err != nil {
		return res, err
	}
	linked := map[[2]string]bool{}
	for _, pr := range pairs {
		linked[[2]string{fmt.Sprint(pr.PackageID), pr.VulnID}] = true
	}
	latest := map[string]time.Time{}
	for _, rs := range refs {
		for _, r := range rs {
			if r.Modified.After(latest[r.ID]) {
				latest[r.ID] = r.Modified
			}
		}
	}
	ids := make([]string, 0, len(latest))
	for id := range latest {
		ids = append(ids, id)
	}
	stored, err := q.VulnsModified(ctx, ids)
	if err != nil {
		return res, err
	}
	have := map[string]time.Time{}
	for _, v := range stored {
		if v.ModifiedAt != nil {
			have[v.ID] = *v.ModifiedAt
		}
	}
	need := map[string]bool{}
	for i, p := range query {
		for _, r := range refs[i] {
			h, ok := have[r.ID]
			if !ok || r.Modified.After(h) || !linked[[2]string{fmt.Sprint(p.ID), r.ID}] {
				need[r.ID] = true
			}
		}
	}
	fetch := make([]string, 0, len(need))
	for id := range need {
		fetch = append(fetch, id)
	}
	advisories, err := s.fetchAll(ctx, fetch)
	if err != nil {
		return res, err
	}
	res.Advisories = len(advisories)
	byID := map[string]*Advisory{}
	for _, a := range advisories {
		byID[a.ID] = a
	}

	// One transaction: advisories, each package's current set, checked marks.
	// A package whose needed advisory failed to fetch isn't marked checked,
	// so the next sync retries it.
	err = db.InTx(ctx, s.Pool, func(q *db.Queries, _ pgx.Tx) error {
		now := time.Now()
		for _, a := range advisories {
			sev, score, ok := SeverityOf(a)
			if err := q.UpsertVuln(ctx, db.UpsertVulnParams{
				ID: a.ID, Aliases: nonNil(a.Aliases), Summary: summary(a), Severity: sev,
				CvssScore: pgtype.Float8{Float64: score, Valid: ok}, Url: AdvisoryURL(a),
				PublishedAt: a.Published, ModifiedAt: ptr(a.Modified), WithdrawnAt: a.Withdrawn, FetchedAt: now,
			}); err != nil {
				return err
			}
		}
		checked := make([]int64, 0, len(query))
	packages:
		for i, p := range query {
			keep := make([]string, 0, len(refs[i]))
			for _, r := range refs[i] {
				keep = append(keep, r.ID)
				a := byID[r.ID]
				if a == nil {
					if need[r.ID] {
						continue packages // details missing: retry this package next sync
					}
					continue // linked before, unchanged: keep the stored row
				}
				if err := q.UpsertPackageVuln(ctx, db.UpsertPackageVulnParams{
					PackageID: p.ID, VulnID: r.ID, FixedIn: nonNil(FixedIn(a, p.Ecosystem, p.Name)),
				}); err != nil {
					return err
				}
			}
			if err := q.DeletePackageVulnsExcept(ctx, db.DeletePackageVulnsExceptParams{PackageID: p.ID, Keep: keep}); err != nil {
				return err
			}
			if len(refs[i]) > 0 {
				res.Affected++
			}
			checked = append(checked, p.ID)
		}
		if err := q.MarkPackagesChecked(ctx, db.MarkPackagesCheckedParams{Ids: checked, At: &now}); err != nil {
			return err
		}
		// Whole fleet: a withdrawn advisory affects packages outside this batch.
		_, _, err := Reconcile(ctx, q, 0, now)
		return err
	})
	return res, err
}

// fetchAll gets advisory details with bounded concurrency.
func (s *Syncer) fetchAll(ctx context.Context, ids []string) ([]*Advisory, error) {
	n := s.Concurrency
	if n <= 0 {
		n = 4
	}
	var (
		mu   sync.Mutex
		out  []*Advisory
		errs []error
		wg   sync.WaitGroup
		sem  = make(chan struct{}, n)
	)
	for _, id := range ids {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			a, err := s.OSV.Vuln(ctx, id)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			out = append(out, a)
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// A few failed details don't stop the sync; those packages retry next time.
	if len(errs) > 0 && len(out) == 0 {
		return nil, fmt.Errorf("osv: all %d advisory fetches failed, first: %w", len(errs), errs[0])
	}
	if len(errs) > 0 {
		s.Log.Warn("some OSV advisory fetches failed; retried next sync", "failed", len(errs), "err", errs[0])
	}
	return out, nil
}

// queryable: OSV matches release versions, not branches (dev-main, 2.x-dev).
func queryable(version string) bool {
	return version != "" && version[0] >= '0' && version[0] <= '9' && !strings.HasSuffix(version, "-dev")
}

func summary(a *Advisory) string {
	if a.Summary != "" {
		return a.Summary
	}
	d, _, _ := strings.Cut(strings.TrimSpace(a.Details), "\n")
	if r := []rune(d); len(r) > 200 {
		d = string(r[:200]) + "…"
	}
	return d
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func ptr[T any](v T) *T { return &v }
