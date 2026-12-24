// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

type fakeSigner struct{ err error }

func (f fakeSigner) clearsign(_ context.Context, text []byte) ([]byte, error) {
	return append([]byte("SIGNED\n"), text...), f.err
}
func (f fakeSigner) keyring(context.Context) ([]byte, error) { return []byte("PUBKEY"), nil }

func newRepo(t *testing.T) *repo {
	t.Helper()
	at := time.Date(2026, 12, 24, 9, 5, 0, 0, time.FixedZone("TMT", 5*3600))
	return &repo{dir: t.TempDir(), sign: fakeSigner{}, now: func() time.Time { return at }}
}

func bins(s string) map[string][]byte {
	return map[string][]byte{"amd64": []byte(s + " amd64"), "arm64": []byte(s + " arm64!")}
}

func read(t *testing.T, r *repo, elem ...string) string {
	t.Helper()
	data, err := os.ReadFile(r.path(elem...))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// members splits a .deb (ar archive) and unpacks its tarballs: "control.tar.gz/./postinst" → content.
func members(t *testing.T, deb string) (order []string, files map[string]string, modes map[string]int64) {
	t.Helper()
	rest, ok := strings.CutPrefix(deb, "!<arch>\n")
	if !ok {
		t.Fatal("not an ar archive")
	}
	files, modes = map[string]string{}, map[string]int64{}
	for len(rest) > 0 {
		h := rest[:60]
		name := strings.TrimSpace(h[:16])
		size, err := strconv.Atoi(strings.TrimSpace(h[48:58]))
		if err != nil || h[58:] != "`\n" {
			t.Fatalf("bad ar header %q", h)
		}
		body := rest[60 : 60+size]
		rest = rest[60+size+size%2:]
		order = append(order, name)
		if !strings.HasSuffix(name, ".tar.gz") {
			files[name] = body
			continue
		}
		gz, err := gzip.NewReader(strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		dirs := map[string]bool{}
		for tr := tar.NewReader(gz); ; {
			th, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			if th.Uid != 0 || th.Gid != 0 {
				t.Errorf("%s is owned by %d:%d", th.Name, th.Uid, th.Gid)
			}
			if th.Typeflag == tar.TypeDir {
				dirs[th.Name] = true
				continue
			}
			if d := th.Name[:strings.LastIndex(th.Name, "/")+1]; !dirs[d] {
				t.Errorf("%s comes before its directory", th.Name)
			}
			data, _ := io.ReadAll(tr)
			files[name+"/"+th.Name], modes[name+"/"+th.Name] = string(data), th.Mode
		}
	}
	return order, files, modes
}

func TestPackage(t *testing.T) {
	r := newRepo(t)
	if err := r.add(context.Background(), "canary", "0.3.0-rc.1", bins("v1")); err != nil {
		t.Fatal(err)
	}
	order, files, modes := members(t, read(t, r, "pool", "copan-agent_0.3.0~rc.1_amd64.deb"))
	if want := []string{"debian-binary", "control.tar.gz", "data.tar.gz"}; !slices.Equal(order, want) {
		t.Errorf("members %v, want %v", order, want)
	}
	if files["debian-binary"] != "2.0\n" {
		t.Errorf("debian-binary %q", files["debian-binary"])
	}
	control := files["control.tar.gz/./control"]
	for name, want := range map[string]string{"Package": "copan-agent", "Version": "0.3.0~rc.1", "Architecture": "amd64"} {
		if got := field(control, name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	for path, mode := range map[string]int64{
		"control.tar.gz/./postinst": 0o755, "control.tar.gz/./prerm": 0o755, "control.tar.gz/./postrm": 0o755,
		"data.tar.gz/./usr/bin/copan-agent":                    0o755,
		"data.tar.gz/./usr/share/keyrings/copan-agent.gpg":     0o644,
		"data.tar.gz/./etc/apt/preferences.d/copan-agent":      0o644,
		"data.tar.gz/./lib/systemd/system/copan-agent.service": 0o644,
	} {
		if files[path] == "" || modes[path] != mode {
			t.Errorf("%s: %d bytes, mode %o, want mode %o", path, len(files[path]), modes[path], mode)
		}
	}
	if files["data.tar.gz/./usr/bin/copan-agent"] != "v1 amd64" {
		t.Error("wrong binary in the package")
	}
	if got := files["control.tar.gz/./conffiles"]; got != "/etc/apt/preferences.d/copan-agent\n" {
		t.Errorf("conffiles %q", got)
	}
}

// checkIndex: InRelease names every index with its real hash and size, each
// is there by hash too, and every package matches its paragraph.
func checkIndex(t *testing.T, r *repo, channel string, want ...string) {
	t.Helper()
	rel := read(t, r, "dists", channel, "InRelease")
	if field(rel, "Suite") != channel || field(rel, "Origin") != "Copan" || field(rel, "Date") != "Thu, 24 Dec 2026 04:05:00 UTC" {
		t.Errorf("%s InRelease:\n%s", channel, rel)
	}
	for _, arch := range arches {
		for _, name := range []string{"Packages", "Packages.gz"} {
			data := read(t, r, indexPath(channel, arch, name))
			sum := fmt.Sprintf("%x", sha256.Sum256([]byte(data)))
			if line := fmt.Sprintf(" %s %d main/binary-%s/%s\n", sum, len(data), arch, name); !strings.Contains(rel, line) {
				t.Errorf("%s InRelease lacks %q", channel, line)
			}
			if read(t, r, indexPath(channel, arch, filepath.Join("by-hash", "SHA256", sum))) != data {
				t.Errorf("%s %s by hash differs", channel, name)
			}
		}
		ps, err := r.paragraphs(channel, arch)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range ps {
			deb := read(t, r, field(p, "Filename"))
			if field(p, "SHA256") != fmt.Sprintf("%x", sha256.Sum256([]byte(deb))) || field(p, "Size") != strconv.Itoa(len(deb)) || field(p, "Architecture") != arch {
				t.Errorf("%s paragraph does not match its package:\n%s", channel, p)
			}
		}
	}
	if got, _ := r.versions(channel); !slices.Equal(got, want) {
		t.Errorf("%s has %v, want %v", channel, got, want)
	}
}

func TestPublishAndPromote(t *testing.T) {
	ctx := context.Background()
	r := newRepo(t)
	for _, v := range []string{"0.9.0", "0.10.0"} { // 0.10 sorts after 0.9
		if err := r.add(ctx, "canary", v, bins(v)); err != nil {
			t.Fatal(err)
		}
	}
	checkIndex(t, r, "canary", "0.9.0", "0.10.0")
	if vs, _ := r.versions("stable"); len(vs) != 0 {
		t.Errorf("stable has %v before a promote", vs)
	}
	if err := r.promote(ctx, "0.10.0"); err != nil {
		t.Fatal(err)
	}
	checkIndex(t, r, "stable", "0.10.0")

	for name, err := range map[string]error{
		"same version again": r.add(ctx, "canary", "0.10.0", bins("other")),
		"older version":      r.add(ctx, "canary", "0.9.5", bins("x")),
		"prerelease of it":   r.add(ctx, "canary", "0.10.0-rc.1", bins("x")),
		"promoted twice":     r.promote(ctx, "0.10.0"),
		"older than stable":  r.promote(ctx, "0.9.0"),
		"never published":    r.promote(ctx, "0.11.0"),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if read(t, r, "pool", "copan-agent_0.10.0_amd64.deb") == "" {
		t.Error("a refused publish touched the package")
	}
	checkIndex(t, r, "canary", "0.9.0", "0.10.0")
}

func TestPromoteRefusesChangedPackage(t *testing.T) {
	ctx := context.Background()
	r := newRepo(t)
	if err := r.add(ctx, "canary", "0.3.0", bins("x")); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(r.path("pool", "copan-agent_0.3.0_arm64.deb"), []byte("evil"), 0o644)
	if err := r.promote(ctx, "0.3.0"); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Errorf("err = %v", err)
	}
}

func TestFailedSignatureChangesNoIndex(t *testing.T) {
	ctx := context.Background()
	r := newRepo(t)
	if err := r.add(ctx, "canary", "0.3.0", bins("x")); err != nil {
		t.Fatal(err)
	}
	r.sign = fakeSigner{err: errors.New("no pinentry")}
	if err := r.add(ctx, "canary", "0.4.0", bins("y")); err == nil {
		t.Fatal("published without a signature")
	}
	checkIndex(t, r, "canary", "0.3.0")
	r.sign = fakeSigner{}
	if err := r.add(ctx, "canary", "0.4.0", bins("y")); err != nil {
		t.Errorf("retry: %v", err)
	}
	checkIndex(t, r, "canary", "0.3.0", "0.4.0")
}

func TestVersions(t *testing.T) {
	for in, want := range map[string]string{"0.3.0": "0.3.0", "v0.3.0": "0.3.0", "1.2.3-rc.1": "1.2.3-rc.1"} {
		if got, err := parseVersion(in); err != nil || got != want {
			t.Errorf("parseVersion(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "0.3", "0.3.0+build", "0.03.0", "0.3.0-", "0.3.0-a-b", "../0.3.0", "0.3.0\nX: y", "0.3.0-01"} {
		if got, err := parseVersion(in); err == nil {
			t.Errorf("parseVersion(%q) = %q, want an error", in, got)
		}
	}
}

func TestKeyMustBeAFingerprint(t *testing.T) {
	for _, key := range []string{"", "release@example.com", "ABCD1234"} {
		var out bytes.Buffer
		err := run(context.Background(), []string{"promote", "-repo", t.TempDir(), "-key", key, "0.3.0"}, &out, &out)
		if err == nil || !strings.Contains(err.Error(), "key") {
			t.Errorf("-key %q: %v", key, err)
		}
	}
}
