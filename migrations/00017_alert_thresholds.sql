-- Alert thresholds an admin sets in the dashboard (Settings → Alert
-- thresholds) for the server metric rules: CPU, memory, disk and network.
-- A row with no server_id is the fleet default; a row with one overrides it
-- for that server. With no row the built-in default applies
-- (internal/server/alerts.ThresholdMetrics). Deleting a row resets it.

-- +goose Up
CREATE TABLE alert_thresholds (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    server_id      bigint REFERENCES servers (id) ON DELETE CASCADE,
    metric         text             NOT NULL CHECK (metric IN ('cpu', 'mem', 'disk', 'net')),
    -- Above these the alert is a warning / critical; 0 turns that level off.
    -- Percent for cpu, mem and disk; Mbit/s per interface and direction for net.
    warn           double precision NOT NULL DEFAULT 0 CHECK (warn >= 0),
    critical       double precision NOT NULL DEFAULT 0 CHECK (critical >= 0),
    -- How long the average must stay above (cpu, mem, net); 0 for disk,
    -- which judges the latest sample.
    window_seconds integer          NOT NULL DEFAULT 0 CHECK (window_seconds >= 0),
    updated_at     timestamptz      NOT NULL DEFAULT now(),
    CONSTRAINT alert_thresholds_once UNIQUE NULLS NOT DISTINCT (server_id, metric)
);

-- +goose Down
DROP TABLE alert_thresholds;
