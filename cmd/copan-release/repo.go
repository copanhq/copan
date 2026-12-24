// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

// Channels of the repository. A release goes to canary first; promote copies
// it, the same file, to stable.
var channels = []string{"canary", "stable"}

var arches = []string{"amd64", "arm64"}

const keyringName = "copan-agent.gpg"

// signer makes the signatures apt checks. gpgSigner is the real one.
type signer interface {
	// clearsign returns text as a clearsigned OpenPGP message.
	clearsign(ctx context.Context, text []byte) ([]byte, error)
	// keyring returns the public keys servers should trust, unarmored.
	keyring(ctx context.Context) ([]byte, error)
}

// repo is the apt repository on the release machine, which is the only copy
// that is ever signed. Nothing is read back from the server: signing what the
// server says it has would let a compromised one choose what gets signed.
//
//	copan-agent.gpg                            public keys, for install.sh
//	pool/copan-agent_0.3.0_amd64.deb
//	dists/stable/InRelease                     signed; hashes of the indexes
//	dists/stable/main/binary-amd64/Packages    every version in the channel
type repo struct {
	dir  string
	sign signer
	now  func() time.Time
}

func (r *repo) path(elem ...string) string {
	return filepath.Join(append([]string{r.dir}, elem...)...)
}

func indexPath(channel, arch, name string) string {
	return filepath.Join("dists", channel, "main", "binary-"+arch, name)
}

var versionRe = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$`)

// parseVersion accepts 0.3.0, v0.3.0 and prereleases like 0.3.0-rc.1.
func parseVersion(s string) (string, error) {
	v := strings.TrimPrefix(s, "v")
	if !versionRe.MatchString(v) || !semver.IsValid("v"+v) {
		return "", fmt.Errorf("%q is not a version like 0.3.0 or 0.3.0-rc.1", s)
	}
	return v, nil
}

// debVersion: Debian sorts "~" before the end, so 0.3.0~rc.1 < 0.3.0 as in semver.
func debVersion(v string) string { return strings.Replace(v, "-", "~", 1) }
func fromDeb(v string) string    { return strings.Replace(v, "~", "-", 1) }

// paragraphs of a channel's Packages file; none if the channel is new.
func (r *repo) paragraphs(channel, arch string) ([]string, error) {
	data, err := os.ReadFile(r.path(indexPath(channel, arch, "Packages")))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for p := range strings.SplitSeq(string(data), "\n\n") {
		if p = strings.Trim(p, "\n"); p != "" {
			out = append(out, p+"\n")
		}
	}
	return out, nil
}

func field(paragraph, name string) string {
	for line := range strings.Lines(paragraph) {
		if v, ok := strings.CutPrefix(line, name+": "); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// versions in a channel, oldest first.
func (r *repo) versions(channel string) ([]string, error) {
	var out []string
	for _, arch := range arches {
		ps, err := r.paragraphs(channel, arch)
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			if v := fromDeb(field(p, "Version")); !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
	}
	slices.SortFunc(out, func(a, b string) int { return semver.Compare("v"+a, "v"+b) })
	return out, nil
}

// checkNewer refuses a version that is not newer than everything published:
// apt would not upgrade to it, and a published version never changes.
func (r *repo) checkNewer(version string) error {
	for _, ch := range channels {
		vs, err := r.versions(ch)
		if err != nil {
			return err
		}
		if len(vs) > 0 {
			if last := vs[len(vs)-1]; semver.Compare("v"+version, "v"+last) <= 0 {
				return fmt.Errorf("%s is not newer than %s, already in %s: publish a higher version", version, last, ch)
			}
		}
	}
	return nil
}

// add packages the binaries (by arch) as version and puts them in channel.
func (r *repo) add(ctx context.Context, channel, version string, binaries map[string][]byte) error {
	if err := r.checkNewer(version); err != nil {
		return err
	}
	keyring, err := r.sign.keyring(ctx)
	if err != nil {
		return err
	}
	entries := map[string]string{}
	for _, arch := range arches {
		bin, ok := binaries[arch]
		if !ok {
			return fmt.Errorf("no %s binary", arch)
		}
		p := pkg{Version: debVersion(version), Arch: arch, Binary: bin, Keyring: keyring, Time: r.now()}
		data, control, err := p.build()
		if err != nil {
			return err
		}
		name := filepath.Join("pool", fmt.Sprintf("%s_%s_%s.deb", pkgName, p.Version, arch))
		if err := writeFile(r.path(name), data); err != nil {
			return err
		}
		entries[arch] = control + fmt.Sprintf("Filename: %s\nSize: %d\nSHA256: %x\n", filepath.ToSlash(name), len(data), sha256.Sum256(data))
	}
	if err := writeFile(r.path(keyringName), keyring); err != nil {
		return err
	}
	return r.extend(ctx, channel, entries)
}

// promote puts a version that is in canary into stable: the same packages,
// with the hashes from canary's index.
func (r *repo) promote(ctx context.Context, version string) error {
	stable, err := r.versions("stable")
	if err != nil {
		return err
	}
	if n := len(stable); n > 0 && semver.Compare("v"+version, "v"+stable[n-1]) <= 0 {
		return fmt.Errorf("stable already has %s", stable[n-1])
	}
	entries := map[string]string{}
	for _, arch := range arches {
		ps, err := r.paragraphs("canary", arch)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(ps, func(p string) bool { return field(p, "Version") == debVersion(version) })
		if i < 0 {
			return fmt.Errorf("%s (%s) is not in canary: publish it first", version, arch)
		}
		// The package must still be what canary ran.
		data, err := os.ReadFile(r.path(filepath.FromSlash(field(ps[i], "Filename"))))
		if err != nil {
			return err
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != field(ps[i], "SHA256") {
			return fmt.Errorf("%s changed since it was published to canary", field(ps[i], "Filename"))
		}
		entries[arch] = ps[i]
	}
	return r.extend(ctx, "stable", entries)
}

// extend adds one paragraph per arch to the channel's indexes and signs them.
func (r *repo) extend(ctx context.Context, channel string, entries map[string]string) error {
	type index struct {
		name string // relative to dists/<channel>
		data []byte
	}
	var indexes []index
	for _, arch := range arches {
		ps, err := r.paragraphs(channel, arch)
		if err != nil {
			return err
		}
		plain := []byte(strings.Join(append(ps, entries[arch]), "\n"))
		var gz bytes.Buffer
		zw := gzip.NewWriter(&gz)
		zw.Write(plain)
		if err := zw.Close(); err != nil {
			return err
		}
		dir := "main/binary-" + arch + "/"
		indexes = append(indexes, index{dir + "Packages", plain}, index{dir + "Packages.gz", gz.Bytes()})
	}

	now := r.now().UTC()
	var rel strings.Builder
	fmt.Fprintf(&rel, "Origin: Copan\nLabel: Copan\nSuite: %s\nCodename: %s\nDate: %s\nArchitectures: %s\nComponents: main\nAcquire-By-Hash: yes\nSHA256:\n",
		channel, channel, now.Format("Mon, 02 Jan 2006 15:04:05 UTC"), strings.Join(arches, " "))
	for _, ix := range indexes {
		fmt.Fprintf(&rel, " %x %d %s\n", sha256.Sum256(ix.data), len(ix.data), ix.name)
	}
	// Sign first: a declined passphrase must not leave changed indexes behind.
	signed, err := r.sign.clearsign(ctx, []byte(rel.String()))
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	for _, ix := range indexes {
		dst := r.path("dists", channel, filepath.FromSlash(ix.name))
		// By hash too: a server that fetched the previous InRelease a moment
		// ago still finds the index it names.
		byHash := filepath.Join(filepath.Dir(dst), "by-hash", "SHA256", fmt.Sprintf("%x", sha256.Sum256(ix.data)))
		for _, f := range []string{byHash, dst} {
			if err := writeFile(f, ix.data); err != nil {
				return err
			}
		}
	}
	return writeFile(r.path("dists", channel, "InRelease"), signed)
}

// push copies the repository to the server. InRelease goes last: until then
// apt there keeps seeing the previous, complete state.
func (r *repo) push(ctx context.Context, remote string, out io.Writer) error {
	for _, args := range [][]string{{"--exclude=InRelease"}, nil} {
		args = append([]string{"-rtp"}, args...)
		cmd := exec.CommandContext(ctx, "rsync", append(args, r.dir+"/", strings.TrimRight(remote, "/")+"/")...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, out, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("rsync to %s: %w", remote, err)
		}
	}
	return nil
}

// writeFile replaces dst atomically, world-readable: the server serves it.
func writeFile(dst string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(dst), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), dst)
}

// gpgSigner signs with the first of keys (fingerprints) from the user's gpg
// keyring, so the passphrase stays between gpg and its agent. Servers are
// given all of them, which is how a new key is introduced before it is used.
type gpgSigner struct{ keys []string }

func (g gpgSigner) run(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "gpg", args...)
	cmd.Stdin = bytes.NewReader(stdin)
	cmd.Stderr = os.Stderr
	return cmd.Output()
}

func (g gpgSigner) clearsign(ctx context.Context, text []byte) ([]byte, error) {
	return g.run(ctx, text, "--quiet", "--local-user", g.keys[0], "--digest-algo", "SHA512", "--clearsign")
}

func (g gpgSigner) keyring(ctx context.Context) ([]byte, error) {
	var out []byte
	for _, k := range g.keys { // one by one: gpg skips keys it doesn't have
		pub, err := g.run(ctx, nil, "--quiet", "--batch", "--export-options", "export-minimal", "--export", k)
		if err != nil {
			return nil, err
		}
		if len(pub) == 0 {
			return nil, fmt.Errorf("gpg has no public key %s", k)
		}
		out = append(out, pub...)
	}
	return out, nil
}
