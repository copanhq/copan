-- nginx logs as the agents report them (NginxLogSample): every line of
-- every access and error log, and per-minute traffic of each virtual host.

-- +goose Up
CREATE TABLE nginx_traffic (
    -- Start of the minute.
    time         timestamptz NOT NULL,
    server_id    bigint      NOT NULL,
    -- The server block's first server_name; '_' catch-all, '' unattributed.
    vhost        text        NOT NULL,
    requests     integer     NOT NULL,
    status_2xx   integer     NOT NULL DEFAULT 0,
    status_3xx   integer     NOT NULL DEFAULT 0,
    status_4xx   integer     NOT NULL DEFAULT 0,
    status_5xx   integer     NOT NULL DEFAULT 0,
    bytes        bigint      NOT NULL DEFAULT 0,
    -- $request_time / $upstream_response_time percentiles in ms over
    -- *_count requests; NULL when the log format has no such variable.
    rt_count     integer,
    rt_p50       real,
    rt_p95       real,
    rt_p99       real,
    urt_count    integer,
    urt_p50      real,
    urt_p95      real,
    urt_p99      real,
    -- An agent sends each minute once; a resend after a crash replaces it.
    UNIQUE (server_id, vhost, time)
);
SELECT create_hypertable('nginx_traffic', by_range('time', INTERVAL '7 days'));
ALTER TABLE nginx_traffic SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'server_id, vhost',
    timescaledb.compress_orderby = 'time DESC'
);
SELECT add_compression_policy('nginx_traffic', INTERVAL '7 days');
SELECT add_retention_policy('nginx_traffic', INTERVAL '365 days');

-- One row per log line. Raw lines are the bulk of the data: they are kept
-- 30 days (traffic above keeps the year). To keep them longer:
--   SELECT remove_retention_policy('nginx_logs');
--   SELECT add_retention_policy('nginx_logs', INTERVAL '90 days');
CREATE TABLE nginx_logs (
    time        timestamptz NOT NULL,
    server_id   bigint      NOT NULL,
    -- The agent's line id (file inode and offset): a resent line is stored once.
    id          bigint      NOT NULL,
    kind        text        NOT NULL CHECK (kind IN ('access', 'error')),
    file        text        NOT NULL,
    vhost       text        NOT NULL DEFAULT '',
    -- Access lines; status NULL: the line didn't fit its log_format.
    remote_addr inet,
    method      text        NOT NULL DEFAULT '',
    uri         text        NOT NULL DEFAULT '',
    status      smallint,
    bytes       bigint,
    request_ms  real,
    upstream_ms real,
    -- Error lines: debug … emerg; message without nginx's prefix and context.
    level       text        NOT NULL DEFAULT '',
    message     text        NOT NULL DEFAULT '',
    -- The line as written.
    line        text        NOT NULL,
    UNIQUE (server_id, time, id)
);
SELECT create_hypertable('nginx_logs', by_range('time', INTERVAL '1 day'));
ALTER TABLE nginx_logs SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'server_id',
    timescaledb.compress_orderby = 'time DESC, id DESC'
);
SELECT add_compression_policy('nginx_logs', INTERVAL '2 days');
SELECT add_retention_policy('nginx_logs', INTERVAL '30 days');

-- +goose Down
DROP TABLE nginx_logs;
DROP TABLE nginx_traffic;
