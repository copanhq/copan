// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package update is copan-agent's self-update: release manifests signed with
// an offline ed25519 key, staging a new binary as the unprivileged agent
// (Stager), and installing it as root with a rollback (Installer).
//
// Trust: the only thing that makes a binary installable is a signature by one
// of the keys compiled into the agent (keys.go). copan-server only relays the
// manifest and serves the file; a compromised server can withhold updates, not
// push code. The agent refuses downgrades, other architectures and anything
// whose size or SHA-256 differ from the signed manifest, and the root
// installer checks all of it again on its own copy of the file.
//
// Uses only the standard library: it ships in every agent binary.
package update

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// MaxSize caps a release binary (~10 MiB today, budget 16 MiB in CI).
const MaxSize = 64 << 20

// signContext is prepended to the manifest before signing, so a signature
// made with the release key for anything else can never pass as a manifest.
const signContext = "copan-agent release manifest v1\x00"

// Manifest describes one release binary. It is signed as the exact bytes
// that were written, and those bytes travel unchanged from the release
// machine through the server to the agent.
type Manifest struct {
	Version string `json:"version"` // "0.2.0"
	Arch    string `json:"arch"`    // GOARCH: "amd64", "arm64"
	SHA256  string `json:"sha256"`  // hex, lowercase
	Size    int64  `json:"size"`    // bytes
}

var (
	ErrNoKeys    = errors.New("no release keys in this build")
	ErrSignature = errors.New("manifest signature does not verify with any release key")
)

// Keys returns the release public keys compiled into this build.
func Keys() ([]ed25519.PublicKey, error) { return ParseKeys(releaseKeys) }

// ParseKeys parses comma-separated base64 ed25519 public keys.
func ParseKeys(s string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for k := range strings.SplitSeq(s, ",") {
		if k = strings.TrimSpace(k); k == "" {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("release key %q is not a base64 ed25519 public key", k)
		}
		keys = append(keys, ed25519.PublicKey(b))
	}
	return keys, nil
}

// Sign signs a manifest; the release helper uses it, the agent never does.
func Sign(priv ed25519.PrivateKey, manifest []byte) []byte {
	return ed25519.Sign(priv, signedMessage(manifest))
}

func signedMessage(manifest []byte) []byte {
	return append([]byte(signContext), manifest...)
}

// Verify checks sig over manifest with any of keys and decodes the manifest
// strictly. It checks the manifest is well-formed, not that it fits this
// agent: see Manifest.Check for that.
func Verify(keys []ed25519.PublicKey, manifest, sig []byte) (Manifest, error) {
	if len(keys) == 0 {
		return Manifest{}, ErrNoKeys
	}
	ok := false
	if len(sig) == ed25519.SignatureSize {
		msg := signedMessage(manifest)
		for _, k := range keys {
			if ed25519.Verify(k, msg, sig) {
				ok = true
				break
			}
		}
	}
	if !ok {
		return Manifest{}, ErrSignature
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(manifest))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if dec.More() {
		return Manifest{}, errors.New("manifest: trailing data")
	}
	if err := m.valid(); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	return m, nil
}

var (
	archRe = regexp.MustCompile(`^[a-z0-9]{2,16}$`)
	hashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (m Manifest) valid() error {
	switch {
	case !ValidVersion(m.Version):
		return fmt.Errorf("bad version %q", m.Version)
	case !archRe.MatchString(m.Arch):
		return fmt.Errorf("bad arch %q", m.Arch)
	case !hashRe.MatchString(m.SHA256):
		return fmt.Errorf("bad sha256 %q", m.SHA256)
	case m.Size <= 0 || m.Size > MaxSize:
		return fmt.Errorf("bad size %d", m.Size)
	}
	return nil
}

// Check decides whether a verified manifest may replace the agent at version
// current on arch: same architecture and strictly newer, never a downgrade or
// a reinstall.
func (m Manifest) Check(current, arch string) error {
	if m.Arch != arch {
		return fmt.Errorf("release is for %s, this agent is %s", m.Arch, arch)
	}
	c, err := Compare(m.Version, current)
	if err != nil {
		return err
	}
	if c <= 0 {
		return fmt.Errorf("release %s is not newer than the running %s: downgrades are refused", m.Version, current)
	}
	return nil
}

// CheckSelf is Check against this binary's architecture.
func (m Manifest) CheckSelf(current string) error { return m.Check(current, runtime.GOARCH) }

// HashHex is the manifest form of a SHA-256 sum.
func HashHex(sum []byte) string { return hex.EncodeToString(sum) }

// ---- versions ----

// Semantic versions: MAJOR.MINOR.PATCH[-prerelease][+build], optional "v".
var versionRe = regexp.MustCompile(`^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)

// ValidVersion reports whether v is a semantic version (also safe to use as
// a path segment: no slashes, no "..").
func ValidVersion(v string) bool {
	if len(v) > 64 || !versionRe.MatchString(v) {
		return false
	}
	pre := versionRe.FindStringSubmatch(v)[4]
	return pre == "" || !slices.Contains(strings.Split(pre, "."), "")
}

// Compare orders semantic versions: -1, 0 or 1. Build metadata is ignored and
// a prerelease sorts before its release (0.2.0-rc.1 < 0.2.0), as in semver 2.
func Compare(a, b string) (int, error) {
	pa, err := parseVersion(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseVersion(b)
	if err != nil {
		return 0, err
	}
	for i := range 3 {
		if pa.num[i] != pb.num[i] {
			return cmpInt(pa.num[i], pb.num[i]), nil
		}
	}
	switch {
	case len(pa.pre) == 0 && len(pb.pre) == 0:
		return 0, nil
	case len(pa.pre) == 0:
		return 1, nil
	case len(pb.pre) == 0:
		return -1, nil
	}
	for i := 0; i < len(pa.pre) && i < len(pb.pre); i++ {
		if c := comparePre(pa.pre[i], pb.pre[i]); c != 0 {
			return c, nil
		}
	}
	return cmpInt(uint64(len(pa.pre)), uint64(len(pb.pre))), nil
}

// Newer reports whether a is a strictly newer version than b; false when
// either isn't a version.
func Newer(a, b string) bool {
	c, err := Compare(a, b)
	return err == nil && c > 0
}

type version struct {
	num [3]uint64
	pre []string
}

func parseVersion(v string) (version, error) {
	if !ValidVersion(v) {
		return version{}, fmt.Errorf("%q is not a semantic version", v)
	}
	m := versionRe.FindStringSubmatch(v)
	var out version
	for i := range 3 {
		n, err := strconv.ParseUint(m[i+1], 10, 64)
		if err != nil {
			return version{}, fmt.Errorf("%q is not a semantic version", v)
		}
		out.num[i] = n
	}
	if m[4] != "" {
		out.pre = strings.Split(m[4], ".")
	}
	return out, nil
}

func comparePre(a, b string) int {
	na, ea := strconv.ParseUint(a, 10, 64)
	nb, eb := strconv.ParseUint(b, 10, 64)
	switch {
	case ea == nil && eb == nil:
		return cmpInt(na, nb)
	case ea == nil:
		return -1 // numeric identifiers sort before alphanumeric ones
	case eb == nil:
		return 1
	}
	return strings.Compare(a, b)
}

func cmpInt(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
