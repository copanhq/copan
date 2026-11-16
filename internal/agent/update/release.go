// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"
)

// Release files next to a binary, as copan-release sign writes them.
const (
	ManifestSuffix  = ".manifest.json"
	SignatureSuffix = ".manifest.sig" // base64
)

// SignedRelease is a binary with its verified manifest.
type SignedRelease struct {
	Manifest
	ManifestBytes []byte
	Signature     []byte
}

// ReadSigned verifies bin against bin.manifest.json and bin.manifest.sig with
// keys, including the binary's size and SHA-256. For the release tools and
// copan-server, never the agent.
func ReadSigned(bin string, keys []ed25519.PublicKey) (SignedRelease, error) {
	manifest, err := os.ReadFile(bin + ManifestSuffix)
	if err != nil {
		return SignedRelease{}, err
	}
	sigText, err := os.ReadFile(bin + SignatureSuffix)
	if err != nil {
		return SignedRelease{}, err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigText)))
	if err != nil {
		return SignedRelease{}, fmt.Errorf("%s%s: %w", bin, SignatureSuffix, err)
	}
	m, err := Verify(keys, manifest, sig)
	if err != nil {
		return SignedRelease{}, fmt.Errorf("%s: %w", bin, err)
	}
	sum, size, err := HashFile(bin)
	if err != nil {
		return SignedRelease{}, err
	}
	if sum != m.SHA256 || size != m.Size {
		return SignedRelease{}, fmt.Errorf("%s does not match its manifest (sha256 %s, %d bytes)", bin, sum, size)
	}
	return SignedRelease{Manifest: m, ManifestBytes: manifest, Signature: sig}, nil
}

// HashFile returns the hex SHA-256 and size of a file.
func HashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return HashHex(h.Sum(nil)), n, nil
}
