// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package collect

import (
	"context"
	"time"
)

type Collector interface {
	Name() string
	Interval() time.Duration
	Collect(ctx context.Context) (any, error)
}
