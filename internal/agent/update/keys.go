// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package update

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// DefaultKeysFile overrides the compiled-in keys on a host: one base64
// ed25519 public key per line, "#" comments. install.sh writes it for
// --release-key (own builds) and --no-self-update (empty file). It must be
// owned by root and not writable by anyone else: whoever can add a key there
// can make root install their binary.
const DefaultKeysFile = "/etc/copan/release-keys"

// releaseKeys are the official release keys (base64, comma-separated): the
// public half of the key CI signs releases with (.github/workflows/release.yml).
// Set once by the project maintainers; changed only to rotate the key
// (docs/agent-updates.md). A build may also set them at link time:
//
//	go build -ldflags "-X github.com/copanhq/copan/internal/agent/update.releaseKeys=KEY1,KEY2" ./cmd/copan-agent
//
// Empty, and no DefaultKeysFile on the host: self-update is off.
var releaseKeys = ""

// Keys returns the release public keys compiled into this build.
func Keys() ([]ed25519.PublicKey, error) { return ParseKeys(releaseKeys) }

// LoadKeys returns the keys this host trusts: those in path if the file
// exists (an empty file trusts nothing), the compiled-in keys otherwise.
// With strict, the file and its directory must be owned by root and not
// writable by group or others; the root installer always loads strictly.
func LoadKeys(path string, strict bool) (keys []ed25519.PublicKey, fromFile bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		keys, err := Keys()
		return keys, false, err
	}
	if err != nil {
		return nil, true, err
	}
	if strict {
		if err := checkRootOwned(path); err != nil {
			return nil, true, err
		}
	}
	keys, err = ParseKeysFile(data)
	if err != nil {
		return nil, true, fmt.Errorf("%s: %w", path, err)
	}
	return keys, true, nil
}

// ParseKeysFile parses one key per line; blank lines and "#" comments are skipped.
func ParseKeysFile(data []byte) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		k, err := ParseKeys(line)
		if err != nil || len(k) != 1 {
			return nil, fmt.Errorf("line %d: want one base64 ed25519 public key", n)
		}
		keys = append(keys, k[0])
	}
	return keys, sc.Err()
}
