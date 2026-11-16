// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package rollout

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/copanhq/copan/internal/agent/update"
	"github.com/copanhq/copan/internal/server/db"
)

// AddOptions for AddRelease.
type AddOptions struct {
	DownloadDir string
	// Keys to check the signatures with before anything is published: the
	// same public keys the agents have. Catches a release signed with the
	// wrong key before it fails on 60 servers; not a security boundary.
	Keys []ed25519.PublicKey
	// Latest also replaces the unversioned /download/copan-agent-linux-<arch>
	// that install.sh fetches for new servers.
	Latest bool
}

// AddRelease publishes signed binaries (each with its .manifest.json and
// .manifest.sig from copan-release sign): the binary goes to
// <download dir>/<version>/copan-agent-linux-<arch>, the manifest and
// signature to the database. Adding the same release again is a no-op;
// a different binary under an existing version is refused.
func AddRelease(ctx context.Context, pool *pgxpool.Pool, opts AddOptions, bins []string) ([]update.SignedRelease, error) {
	if len(opts.Keys) == 0 {
		return nil, update.ErrNoKeys
	}
	q := db.New(pool)
	var out []update.SignedRelease
	for _, bin := range bins {
		rel, err := update.ReadSigned(bin, opts.Keys)
		if err != nil {
			return out, err
		}
		if GOARCH(rel.Arch) != rel.Arch {
			return out, fmt.Errorf("%s: architecture %q is not built for Linux servers", bin, rel.Arch)
		}
		old, err := q.GetAgentRelease(ctx, db.GetAgentReleaseParams{Version: rel.Version, Arch: rel.Arch})
		exists := err == nil
		switch {
		case err == nil && old.Sha256 != rel.SHA256:
			return out, fmt.Errorf("%s: release %s/%s already exists with another binary (sha256 %s); publish a new version instead", bin, rel.Version, rel.Arch, old.Sha256)
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return out, err
		}

		name := "copan-agent-linux-" + rel.Arch
		dir := filepath.Join(opts.DownloadDir, rel.Version)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return out, err
		}
		targets := []string{filepath.Join(dir, name)}
		if opts.Latest {
			targets = append(targets, filepath.Join(opts.DownloadDir, name))
		}
		for _, dst := range targets {
			if err := publish(bin, dst, rel.SHA256); err != nil {
				return out, err
			}
		}
		if !exists {
			if err := q.InsertAgentRelease(ctx, db.InsertAgentReleaseParams{
				Version: rel.Version, Arch: rel.Arch, Manifest: rel.ManifestBytes, Signature: rel.Signature,
				Sha256: rel.SHA256, Size: rel.Size,
			}); err != nil {
				return out, err
			}
		}
		out = append(out, rel)
	}
	return out, nil
}

// publish copies src to dst atomically and writes dst.sha256 in the
// sha256sum format install.sh checks.
func publish(src, dst, sum string) error {
	if err := copyAtomic(src, dst, 0o644); err != nil {
		return err
	}
	return writeAtomic(dst+".sha256", []byte(sum+"  "+filepath.Base(dst)+"\n"))
}

func copyAtomic(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+"-*")
	if err != nil {
		return err
	}
	tmp := out.Name()
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Chmod(perm)
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

func writeAtomic(dst string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+"-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}
