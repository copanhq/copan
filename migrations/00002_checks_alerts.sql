-- External checks run from the server (uptime, SSL, domain expiry), alerts
-- with open/resolve dedup, and admin-configured notification channels.

-- +goose Up
CREATE TABLE checks (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- FQDN for uptime/ssl, registrable domain (eTLD+1) for domain expiry.
    target     text        NOT NULL,
    type       text        NOT NULL CHECK (type IN ('uptime', 'ssl', 'domain')),
    -- pending: never run; unknown: couldn't tell (no TLS on 443, no RDAP/WHOIS data).
    status     text        NOT NULL DEFAULT 'pending'
               CHECK (status IN ('pending', 'ok', 'warn', 'fail', 'unknown')),
    -- Consecutive 'fail' results; "site down" needs two in a row.
    fail_count integer     NOT NULL DEFAULT 0,
    message    text        NOT NULL DEFAULT '',
    detail     jsonb       NOT NULL DEFAULT '{}',
    checked_at timestamptz,
    changed_at timestamptz,
    -- false when no live site uses the target any more; kept for history.
    active     boolean     NOT NULL DEFAULT true,
    UNIQUE (target, type)
);

-- Every run, for uptime/latency charts.
CREATE TABLE check_runs (
    time        timestamptz NOT NULL,
    check_id    bigint      NOT NULL,
    status      text        NOT NULL,
    latency_ms  integer,
    http_status integer
);
SELECT create_hypertable('check_runs', by_range('time', INTERVAL '7 days'));
CREATE INDEX check_runs_check ON check_runs (check_id, time DESC);
ALTER TABLE check_runs SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'check_id',
    timescaledb.compress_orderby = 'time DESC'
);
SELECT add_compression_policy('check_runs', INTERVAL '7 days');
SELECT add_retention_policy('check_runs', INTERVAL '365 days');

-- Where alerts go. One row per configured destination; type selects the
-- implementation (internal/server/notify), config is type-specific.
CREATE TABLE alert_channels (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name         text        NOT NULL UNIQUE,
    type         text        NOT NULL,
    config       jsonb       NOT NULL,
    enabled      boolean     NOT NULL DEFAULT true,
    -- Lowest severity sent to this channel.
    min_severity text        NOT NULL DEFAULT 'warning' CHECK (min_severity IN ('warning', 'critical')),
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE alerts (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rule         text        NOT NULL,
    -- What the alert is about, unique per rule: "server:3", "check:17", "server:3:/var".
    subject      text        NOT NULL,
    severity     text        NOT NULL CHECK (severity IN ('warning', 'critical')),
    title        text        NOT NULL,
    detail       text        NOT NULL DEFAULT '',
    server_id    bigint      REFERENCES servers (id) ON DELETE CASCADE,
    state        text        NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'resolved')),
    opened_at    timestamptz NOT NULL,
    resolved_at  timestamptz,
    -- Last evaluation that still found the problem.
    last_seen_at timestamptz NOT NULL
);
-- Dedup: one open alert per (rule, subject).
CREATE UNIQUE INDEX alerts_open ON alerts (rule, subject) WHERE state = 'open';
CREATE INDEX alerts_recent ON alerts (opened_at DESC);

-- One row per (alert event, channel): the audit trail for "did ops get it?".
CREATE TABLE alert_deliveries (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id   bigint      NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
    channel_id bigint      NOT NULL REFERENCES alert_channels (id) ON DELETE CASCADE,
    event      text        NOT NULL CHECK (event IN ('opened', 'resolved')),
    status     text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
    attempts   integer     NOT NULL DEFAULT 0,
    error      text        NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    sent_at    timestamptz,
    UNIQUE (alert_id, channel_id, event)
);

-- +goose Down
DROP TABLE alert_deliveries;
DROP TABLE alerts;
DROP TABLE alert_channels;
DROP TABLE check_runs;
DROP TABLE checks;
