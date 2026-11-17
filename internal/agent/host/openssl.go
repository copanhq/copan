// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package host

import (
	"bufio"
	"bytes"
	"context"
	"regexp"
	"slices"
	"strings"
)

// TLSLibrary is an OpenSSL-compatible library: the system one (`openssl
// version`) or the one nginx runs with (`nginx -V`).
type TLSLibrary struct {
	Name         string `json:"name"`                    // openssl | libressl | boringssl | aws-lc
	Version      string `json:"version,omitempty"`       // run-time: 3.0.13, 1.1.1w, 1.0.2k-fips; "" for BoringSSL
	BuiltVersion string `json:"built_version,omitempty"` // compile-time, only when it differs
	Package      string `json:"package,omitempty"`       // dpkg/rpm package of this version: "libssl3t64 3.0.13-0ubuntu3.6"
}

var (
	// OPENSSL_VERSION_TEXT of OpenSSL and LibreSSL: "OpenSSL 1.1.1f  31 Mar 2020", "LibreSSL 3.8.2".
	tlsTextRe = regexp.MustCompile(`\b(OpenSSL|LibreSSL) (\d+\.\d+\.\d+[0-9A-Za-z.\-]*)`)
	// Forks keep "OpenSSL 1.1.1" for compatibility and name themselves after it:
	// "OpenSSL 1.1.1 (compatible; BoringSSL)", "OpenSSL 1.1.1 (compatible; AWS-LC 1.34.2)".
	tlsCompatRe = regexp.MustCompile(`\(compatible; (BoringSSL|AWS-LC)(?: (\d[^\s)]*))?\)`)
)

// parseTLSText reads one OPENSSL_VERSION_TEXT-style string.
func parseTLSText(s string) (name, version string, ok bool) {
	if m := tlsCompatRe.FindStringSubmatch(s); m != nil {
		return strings.ToLower(m[1]), m[2], true
	}
	if m := tlsTextRe.FindStringSubmatch(s); m != nil {
		return strings.ToLower(m[1]), m[2], true
	}
	return "", "", false
}

// tlsLibrary combines the compile-time and (optional) run-time texts.
func tlsLibrary(built, running string) (TLSLibrary, bool) {
	bn, bv, bok := parseTLSText(built)
	rn, rv, rok := parseTLSText(running)
	switch {
	case rok:
		l := TLSLibrary{Name: rn, Version: rv}
		if bok && (bn != rn || bv != rv) {
			l.BuiltVersion = bv
		}
		return l, true
	case bok:
		return TLSLibrary{Name: bn, Version: bv}, true
	}
	return TLSLibrary{}, false
}

// parseOpenSSLVersion reads `openssl version`. 3.x appends the libcrypto
// actually loaded: "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)".
func parseOpenSSLVersion(out []byte) (TLSLibrary, bool) {
	built, running, _ := strings.Cut(firstLine(out), " (Library: ")
	return tlsLibrary(built, running)
}

// parseNginxTLS reads the "built with" line of `nginx -V`. nginx adds
// "(running with ...)" when the loaded libssl differs from the headers it
// was compiled against. No line: built without SSL.
func parseNginxTLS(out []byte) (TLSLibrary, bool) {
	for _, line := range strings.Split(string(out), "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "built with ")
		if !ok {
			continue
		}
		built, running, _ := strings.Cut(rest, " (running with ")
		return tlsLibrary(built, running)
	}
	return TLSLibrary{}, false
}

// readOpenSSL asks the openssl CLI for the system library. Live only: under
// scan --root the binary is not the described machine's.
func (c *Collector) readOpenSSL(ctx context.Context, h *Host) {
	if !c.live {
		return
	}
	out, err := c.run(ctx, "openssl", "version")
	switch {
	case notInstalled(err):
		return
	case err != nil:
		h.warn("openssl version: %v", err)
		return
	}
	l, ok := parseOpenSSLVersion(out)
	if !ok {
		h.warn("openssl version: unrecognized output %q", firstLine(out))
		return
	}
	h.OpenSSL = &l
}

// sslPackage is an installed libssl package of the system package manager.
type sslPackage struct {
	name, version string // libssl3t64, 3.0.13-0ubuntu3.6
	upstream      string // 3.0.13: what OpenSSL reports about itself
}

func (p sslPackage) String() string { return p.name + " " + p.version }

// libssl packages: Debian/Ubuntu libssl3, libssl3t64, libssl1.1, libssl1.0.0 (not libssl-dev, libssl-doc).
var debLibSSLRe = regexp.MustCompile(`^libssl\d`)

// readSSLPackages marks the TLS libraries that come from a dpkg/rpm package.
// Those get security fixes from the distro (backported, version unchanged),
// so upstream end of life does not apply while the OS is supported.
func (c *Collector) readSSLPackages(ctx context.Context, h *Host) {
	var libs []*TLSLibrary
	if h.OpenSSL != nil {
		libs = append(libs, h.OpenSSL)
	}
	if h.Nginx != nil {
		libs = append(libs, &h.Nginx.TLS)
	}
	if !c.live || !slices.ContainsFunc(libs, func(l *TLSLibrary) bool { return l.Name == "openssl" && l.Version != "" }) {
		return
	}
	pkgs, err := c.sslPackages(ctx)
	if err != nil {
		h.warn("openssl packages: %v", err)
		return
	}
	for _, l := range libs {
		if l.Name != "openssl" {
			continue
		}
		if i := slices.IndexFunc(pkgs, func(p sslPackage) bool { return p.provides(l.Version) }); i >= 0 {
			l.Package = pkgs[i].String()
		}
	}
}

// provides: 1.0.2k-fips (RHEL 7) is package version 1.0.2k.
func (p sslPackage) provides(version string) bool {
	return p.upstream != "" && (version == p.upstream || strings.HasPrefix(version, p.upstream+"-"))
}

// sslPackages asks dpkg, then rpm. Neither installed: no packages, no error.
func (c *Collector) sslPackages(ctx context.Context) ([]sslPackage, error) {
	out, err := c.run(ctx, "dpkg-query", "-W", "-f", "${db:Status-Abbrev}|${Package}|${Version}\n", "libssl*")
	switch {
	case err == nil:
		return parseDpkgSSL(out), nil
	case strings.Contains(err.Error(), "no packages found"):
		return nil, nil
	case !notInstalled(err):
		return nil, err
	}
	out, err = c.run(ctx, "rpm", "-qa", "--qf", "%{NAME}|%{VERSION}|%{RELEASE}\n", "openssl*", "compat-openssl*")
	switch {
	case err == nil:
		return parseRpmSSL(out), nil
	case notInstalled(err):
		return nil, nil
	}
	return nil, err
}

// parseDpkgSSL reads "ii |libssl3t64|3.0.13-0ubuntu3.6" lines; only installed ("ii") libssl.
func parseDpkgSSL(out []byte) []sslPackage {
	var pkgs []sslPackage
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Split(sc.Text(), "|")
		if len(f) != 3 || strings.TrimSpace(f[0]) != "ii" || !debLibSSLRe.MatchString(f[1]) {
			continue
		}
		up := f[2]
		if _, rest, ok := strings.Cut(up, ":"); ok { // epoch
			up = rest
		}
		if i := strings.LastIndexByte(up, '-'); i > 0 { // Debian revision
			up = up[:i]
		}
		pkgs = append(pkgs, sslPackage{name: f[1], version: f[2], upstream: up})
	}
	return pkgs
}

// parseRpmSSL reads "openssl-libs|3.0.7|27.el9" lines: the library packages
// (openssl-libs, openssl11-libs, openssl3-libs, compat-openssl11), not the CLI.
func parseRpmSSL(out []byte) []sslPackage {
	var pkgs []sslPackage
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Split(sc.Text(), "|")
		if len(f) != 3 || !(strings.HasSuffix(f[0], "-libs") || strings.HasPrefix(f[0], "compat-openssl")) {
			continue
		}
		pkgs = append(pkgs, sslPackage{name: f[0], version: f[1] + "-" + f[2], upstream: f[1]})
	}
	return pkgs
}
