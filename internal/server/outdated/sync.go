// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package outdated

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/copanhq/copan/internal/server/db"
)

// Syncer refreshes package_latest for the fleet's direct dependencies.
type Syncer struct {
	Pool     *pgxpool.Pool
	Registry *Registry
	Log      *slog.Logger
	// Recheck: how old a lookup may be before asking again; default 20h,
	// so an hourly job asks about each name about once a day.
	Recheck time.Duration
	// Per run; the rest waits for the next run. Default 1000.
	Batch int
	// Lookups at a time; default 4 (be polite to the registries).
	Concurrency int
	Now         func() time.Time
}

type SyncResult struct {
	Checked  int // answered, including "not in the registry"
	NotFound int
	Failed   int // network or registry errors: retried next run
}

func (s *Syncer) Sync(ctx context.Context) (SyncResult, error) {
	var res SyncResult
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	recheck := s.Recheck
	if recheck <= 0 {
		recheck = 20 * time.Hour
	}
	batch, workers := s.Batch, s.Concurrency
	if batch <= 0 {
		batch = 1000
	}
	if workers <= 0 {
		workers = 4
	}
	log := s.Log
	if log == nil {
		log = slog.Default()
	}
	q := db.New(s.Pool)
	names, err := q.PackageNamesToCheck(ctx, db.PackageNamesToCheckParams{Before: now().Add(-recheck), Lim: int32(batch)})
	if err != nil {
		return res, err
	}

	var mu sync.Mutex
	var firstErr error
	work := make(chan db.PackageNamesToCheckRow)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for p := range work {
				rel, err := s.Registry.Lookup(ctx, p.Ecosystem, p.Name)
				row := db.UpsertPackageLatestParams{Ecosystem: p.Ecosystem, Name: p.Name, ByMajor: json.RawMessage(`{}`), CheckedAt: now()}
				switch {
				case errors.Is(err, ErrNotFound):
					row.Error = ErrNotFound.Error()
				case err != nil:
					mu.Lock()
					res.Failed++
					mu.Unlock()
					if ctx.Err() == nil {
						log.Warn("latest version lookup failed", "ecosystem", p.Ecosystem, "package", p.Name, "err", err)
					}
					continue
				default:
					row.Latest = rel.Latest
					row.ByMajor, _ = json.Marshal(rel.ByMajor)
				}
				err = q.UpsertPackageLatest(ctx, row)
				mu.Lock()
				if err != nil && firstErr == nil {
					firstErr = err
				}
				if err == nil {
					res.Checked++
					if row.Error != "" {
						res.NotFound++
					}
				}
				mu.Unlock()
			}
		})
	}
	for _, p := range names {
		select {
		case work <- p:
		case <-ctx.Done():
		}
	}
	close(work)
	wg.Wait()
	if firstErr == nil {
		firstErr = ctx.Err()
	}
	return res, firstErr
}
