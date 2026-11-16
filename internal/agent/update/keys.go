// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package update

// releaseKeys are the ed25519 public keys (base64, comma-separated) that may
// sign agent releases: two slots, so a new key can be rolled out in one
// release and the old one dropped in the next (docs/agent-updates.md).
//
// The private keys never leave the release machine; copan-server never has
// them. Generate a pair with `go run ./cmd/copan-release keygen` and paste the
// printed public key here. A build may also set them at link time:
//
//	go build -ldflags "-X github.com/copanhq/copan/internal/agent/update.releaseKeys=KEY1,KEY2" ./cmd/copan-agent
//
// Empty: this build cannot verify releases, so self-update is off (the agent
// doesn't advertise it to the server) and only install.sh upgrades it.
var releaseKeys = ""
