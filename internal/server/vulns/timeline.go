// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package vulns

import (
	"context"
	"time"

	"github.com/copanhq/copan/internal/server/db"
)

// Reconcile brings site_vulns in line with the current site_packages,
// package_vulns and sites of one server (serverID 0: the whole fleet): it
// closes the exposures that ended, with the reason, and opens the new ones.
// It is idempotent, so any writer of those tables can call it after its
// change, in the same transaction.
func Reconcile(ctx context.Context, q *db.Queries, serverID int64, at time.Time) (opened, closed int64, err error) {
	if closed, err = q.CloseSiteVulns(ctx, db.CloseSiteVulnsParams{At: at, ServerID: serverID}); err != nil {
		return 0, 0, err
	}
	if opened, err = q.OpenSiteVulns(ctx, db.OpenSiteVulnsParams{At: at, ServerID: serverID}); err != nil {
		return 0, closed, err
	}
	return opened, closed, nil
}
