// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package alerts

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/copanhq/copan/internal/server/db"
	"github.com/copanhq/copan/internal/server/secrets"
)

// SealChannels encrypts channel configs stored in plaintext (written before
// encryption existed) and returns how many it sealed. The server runs it at
// startup; it is a no-op once every row is sealed.
func SealChannels(ctx context.Context, pool *pgxpool.Pool, box *secrets.Box) (int, error) {
	n := 0
	err := db.InTx(ctx, pool, func(q *db.Queries, _ pgx.Tx) error {
		chans, err := q.ListChannels(ctx)
		if err != nil {
			return err
		}
		for _, c := range chans {
			if secrets.IsSealed(c.Config) {
				continue
			}
			sealed, err := box.Seal(secrets.ChannelConfig, c.Config)
			if err != nil {
				return err
			}
			if err := q.SetChannelConfig(ctx, db.SetChannelConfigParams{ID: c.ID, Config: sealed}); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}
