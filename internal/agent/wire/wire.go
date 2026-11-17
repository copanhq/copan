// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package wire

import (
	"fmt"
	"time"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
	"github.com/copanhq/copan/internal/agent/apphealth"
	"github.com/copanhq/copan/internal/agent/authlog"
	"github.com/copanhq/copan/internal/agent/discover"
	"github.com/copanhq/copan/internal/agent/host"
	"github.com/copanhq/copan/internal/agent/metrics"
	"github.com/copanhq/copan/internal/agent/nginxlog"
	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func Envelope(v any, now time.Time) (*agentv1.Envelope, error) {
	e := &agentv1.Envelope{Id: ulid.Make().String(), CollectedAt: timestamppb.New(now)}
	switch v := v.(type) {
	case metrics.Sample:
		e.CollectedAt = timestamppb.New(v.Time) // sample time, not enqueue time
		e.Payload = &agentv1.Envelope_Metrics{Metrics: Metrics(v)}
	case host.Host:
		e.Payload = &agentv1.Envelope_Host{Host: Host(v)}
	case discover.Result:
		e.Payload = &agentv1.Envelope_Inventory{Inventory: Inventory(v)}
	case apphealth.Sample:
		e.Payload = &agentv1.Envelope_AppHealth{AppHealth: AppHealth(v)}
	case nginxlog.Sample:
		e.Payload = &agentv1.Envelope_NginxLogs{NginxLogs: NginxLogs(v)}
	case authlog.Sample:
		e.Payload = &agentv1.Envelope_AuthLogs{AuthLogs: AuthLogs(v)}
	default:
		return nil, fmt.Errorf("wire: unsupported payload %T", v)
	}
	return e, nil
}
