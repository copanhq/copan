// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/copanhq/copan/deploy/deb"
)

const (
	pkgName     = "copan-agent"
	keyringPath = "usr/share/keyrings/copan-agent.gpg"
	pinPath     = "etc/apt/preferences.d/copan-agent"
)

// pkg is one copan-agent package.
type pkg struct {
	Version string // Debian version, see debVersion
	Arch    string // amd64, arm64: GOARCH and Debian agree on these
	Binary  []byte
	Keyring []byte // public keys apt trusts for the repository
	Time    time.Time
}

type file struct {
	path string
	mode int64
	data []byte
}

func (p pkg) files() ([]file, error) {
	files := []file{
		{"usr/bin/copan-agent", 0o755, p.Binary},
		{keyringPath, 0o644, p.Keyring},
	}
	// Units go to /lib, not /usr/lib: deb-systemd-helper before Ubuntu 24.04
	// only looks there, and on a merged /usr it is the same directory.
	for name, dst := range map[string]string{
		"copan-agent.service":        "lib/systemd/system/copan-agent.service",
		"copan-agent-update.service": "lib/systemd/system/copan-agent-update.service",
		"copan-agent-update.timer":   "lib/systemd/system/copan-agent-update.timer",
		"preferences":                pinPath,
	} {
		data, err := deb.FS.ReadFile(name)
		if err != nil {
			return nil, err
		}
		files = append(files, file{dst, 0o644, data})
	}
	slices.SortFunc(files, func(a, b file) int { return strings.Compare(a.path, b.path) })
	return files, nil
}

func (p pkg) control(installedKiB int) string {
	return fmt.Sprintf(`Package: %s
Version: %s
Architecture: %s
Maintainer: Copan
Installed-Size: %d
Section: admin
Priority: optional
Homepage: https://github.com/copanhq/copan
Description: Copan monitoring agent
 Reports metrics, sites, package versions and service status of this server
 to a copan-server. Upgrades itself from the Copan apt repository.
`, pkgName, p.Version, p.Arch, installedKiB)
}

// build returns the .deb and its control paragraph. A .deb is an ar archive of
// a format version, the control files and the installed files; writing it here
// means a release needs no Debian tools (it is made on a Mac).
func (p pkg) build() ([]byte, string, error) {
	files, err := p.files()
	if err != nil {
		return nil, "", err
	}
	var size int
	var sums strings.Builder
	for _, f := range files {
		size += len(f.data)
		fmt.Fprintf(&sums, "%x  %s\n", md5.Sum(f.data), f.path)
	}
	control := p.control((size + 1023) / 1024)
	meta := []file{
		{"control", 0o644, []byte(control)},
		{"md5sums", 0o644, []byte(sums.String())},
		{"conffiles", 0o644, []byte("/" + pinPath + "\n")},
	}
	for _, name := range []string{"postinst", "prerm", "postrm"} {
		data, err := deb.FS.ReadFile(name)
		if err != nil {
			return nil, "", err
		}
		meta = append(meta, file{name, 0o755, data})
	}
	controlTar, err := tarGz(meta, p.Time)
	if err != nil {
		return nil, "", err
	}
	dataTar, err := tarGz(files, p.Time)
	if err != nil {
		return nil, "", err
	}
	var out bytes.Buffer
	out.WriteString("!<arch>\n")
	arMember(&out, "debian-binary", []byte("2.0\n"), p.Time)
	arMember(&out, "control.tar.gz", controlTar, p.Time)
	arMember(&out, "data.tar.gz", dataTar, p.Time)
	return out.Bytes(), control, nil
}

func arMember(w *bytes.Buffer, name string, data []byte, at time.Time) {
	fmt.Fprintf(w, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", name, at.Unix(), 0, 0, "100644", len(data))
	w.Write(data)
	if len(data)%2 == 1 {
		w.WriteByte('\n')
	}
}

// tarGz packs files as root:root, each parent directory first.
func tarGz(files []file, at time.Time) ([]byte, error) {
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(gz)
	dirs := map[string]bool{}
	var mkdir func(dir string) error
	mkdir = func(dir string) error {
		if dirs[dir] {
			return nil
		}
		dirs[dir] = true
		name := "./"
		if dir != "." {
			if err := mkdir(path.Dir(dir)); err != nil {
				return err
			}
			name += dir + "/"
		}
		return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: 0o755, ModTime: at, Uname: "root", Gname: "root", Format: tar.FormatUSTAR})
	}
	for _, f := range files {
		if err := mkdir(path.Dir(f.path)); err != nil {
			return nil, err
		}
		h := &tar.Header{Typeflag: tar.TypeReg, Name: "./" + f.path, Mode: f.mode, Size: int64(len(f.data)), ModTime: at, Uname: "root", Gname: "root", Format: tar.FormatUSTAR}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := io.Copy(tw, bytes.NewReader(f.data)); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
