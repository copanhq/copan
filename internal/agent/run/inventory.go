// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package run

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/copanhq/copan/internal/agent/collect"
	"github.com/copanhq/copan/internal/agent/config"
	"github.com/copanhq/copan/internal/agent/discover"
	"github.com/copanhq/copan/internal/agent/lockfile"
	"github.com/copanhq/copan/internal/agent/nginxlog"
)

const inventoryCheckInterval = 5 * time.Minute

// Inventory makes site discovery a collector: sites, stacks, versions and
// packages, every 6 hours, when the server asks, and soon after a deploy.
//
// After each collection it remembers a fingerprint: the lock hash of every
// site and a stat-based hash of the nginx config directory. Changed compares
// against it cheaply (hashing lock files, no parsing; stat only for nginx),
// so a `composer install`, an `npm ci` or a new site in sites-enabled shows
// up within CheckEvery instead of up to 6 hours later.
type Inventory struct {
	FS         fs.FS
	Overrides  []config.Site
	NginxConf  string        // default discover.DefaultNginxConf
	CheckEvery time.Duration // default 5m

	mu   sync.Mutex
	last *fingerprint
}

type fingerprint struct {
	locks map[string]string // app path → lock hash ("" = no lock files)
	nginx string
}

var (
	_ collect.Collector = (*Inventory)(nil)
	_ ChangeDetector    = (*Inventory)(nil)
)

func (*Inventory) Name() string            { return "inventory" }
func (*Inventory) Interval() time.Duration { return 6 * time.Hour }

func (i *Inventory) CheckInterval() time.Duration {
	return cmp.Or(i.CheckEvery, inventoryCheckInterval)
}

func (i *Inventory) Collect(ctx context.Context) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Fingerprint nginx before discovery: an edit landing during the scan
	// then shows up as a change on the next check instead of being missed.
	nginx := i.nginxFingerprint()
	res, err := discover.Discover(i.FS, discover.Options{NginxConf: i.nginxConf(), Overrides: i.Overrides, Packages: true})
	if err != nil {
		return nil, err
	}
	nginxlog.Annotate(i.FS, &res) // unreadable or unsplittable logs, on the site page

	fp := &fingerprint{locks: map[string]string{}, nginx: nginx}
	for _, s := range res.Sites {
		if s.Path != "" {
			fp.locks[s.Path] = s.LockHash
		}
	}
	i.mu.Lock()
	i.last = fp
	i.mu.Unlock()
	return res, nil
}

// Changed reports whether a lock file or the nginx config differs from the
// last collection, and why. False until the first collection.
func (i *Inventory) Changed(ctx context.Context) (bool, string) {
	i.mu.Lock()
	last := i.last
	i.mu.Unlock()
	if last == nil {
		return false, ""
	}

	var changed []string
	for _, p := range slices.Sorted(maps.Keys(last.locks)) {
		if ctx.Err() != nil {
			return false, ""
		}
		if lockfile.Hash(i.FS, p) != last.locks[p] {
			changed = append(changed, p)
		}
	}
	if len(changed) > 0 {
		return true, "lock files changed in " + strings.Join(changed, ", ")
	}
	if i.nginxFingerprint() != last.nginx {
		return true, "nginx config changed under " + path.Dir(i.nginxConf())
	}
	return false, ""
}

func (i *Inventory) nginxConf() string { return cmp.Or(i.NginxConf, discover.DefaultNginxConf) }

// nginxFingerprint hashes path, size and mtime of everything under the nginx
// config dir (sites-available, sites-enabled, conf.d, snippets): an edited,
// added, removed or re-linked site changes it. Contents aren't read.
func (i *Inventory) nginxFingerprint() string {
	h := sha256.New()
	root := strings.TrimPrefix(path.Dir(i.nginxConf()), "/")
	_ = fs.WalkDir(i.FS, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			fmt.Fprintf(h, "%s\x00error\x00", p) // e.g. permission denied: still part of the state
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		fmt.Fprintf(h, "%s\x00%d\x00%d\x00%d\x00", p, info.Mode(), info.Size(), info.ModTime().UnixNano())
		return nil
	})
	return hex.EncodeToString(h.Sum(nil))
}
