-- App health from the framework libraries (docs/app-health.md), as the
-- agents report it: the latest answer per site, and every answer for a
-- while (the "failed jobs growing" rule, charts).

-- +goose Up
CREATE TABLE app_health (
    site_id               bigint      PRIMARY KEY REFERENCES sites (id) ON DELETE CASCADE,
    url                   text        NOT NULL,
    status                text        NOT NULL CHECK (status IN ('ok', 'warn', 'fail', 'unreachable')),
    -- How many answers in a row had this status; the alert rules want two.
    streak                integer     NOT NULL DEFAULT 1,
    http_status           integer,
    latency_ms            integer,
    error                 text        NOT NULL DEFAULT '',
    -- [{"name", "status", "message", "duration_ms"}]
    checks                jsonb       NOT NULL DEFAULT '[]',
    failed_jobs           bigint,
    queue_size            bigint,
    scheduler_last_run_at timestamptz,
    pending_migrations    bigint,
    debug                 boolean     NOT NULL DEFAULT false,
    environment           text        NOT NULL DEFAULT '',
    -- The agent's collected_at of this answer, and when the status last changed.
    checked_at            timestamptz NOT NULL,
    changed_at            timestamptz NOT NULL
);

CREATE TABLE app_health_runs (
    time        timestamptz NOT NULL,
    site_id     bigint      NOT NULL,
    status      text        NOT NULL,
    latency_ms  integer,
    failed_jobs bigint,
    queue_size  bigint
);
SELECT create_hypertable('app_health_runs', by_range('time', INTERVAL '7 days'));
CREATE INDEX app_health_runs_site ON app_health_runs (site_id, time DESC);
ALTER TABLE app_health_runs SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'site_id',
    timescaledb.compress_orderby = 'time DESC'
);
SELECT add_compression_policy('app_health_runs', INTERVAL '7 days');
SELECT add_retention_policy('app_health_runs', INTERVAL '365 days');

-- +goose Down
DROP TABLE app_health_runs;
DROP TABLE app_health;
