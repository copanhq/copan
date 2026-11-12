// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package notify

import (
	"encoding/json"

	"github.com/copanhq/copan/internal/server/secrets"
)

// FromStored builds a Channel from its config as stored in alert_channels:
// sealed with the server's secret key (see package secrets).
func FromStored(box *secrets.Box, typ string, stored json.RawMessage) (Channel, error) {
	config, err := box.Open(secrets.ChannelConfig, stored)
	if err != nil {
		return nil, err
	}
	return New(typ, config)
}
