package run

import (
	"context"
	"io/fs"
	"time"

	"github.com/copanhq/copan/internal/agent/collect"
	"github.com/copanhq/copan/internal/agent/config"
	"github.com/copanhq/copan/internal/agent/discover"
)

// Inventory makes site discovery a collector: sites, stacks, versions and
// packages, every 6 hours and whenever the server asks (Trigger("inventory")).
type Inventory struct {
	FS        fs.FS
	Overrides []config.Site
}

var _ collect.Collector = Inventory{}

func (Inventory) Name() string            { return "inventory" }
func (Inventory) Interval() time.Duration { return 6 * time.Hour }

func (i Inventory) Collect(ctx context.Context) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return discover.Discover(i.FS, discover.Options{Overrides: i.Overrides, Packages: true})
}
