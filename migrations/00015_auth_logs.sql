-- Auth logs as the agents report them (AuthLogSample): the auth and authpriv
-- entries of each server's systemd journal, what /var/log/auth.log holds.
-- Small next to nginx logs and the record of who got in: kept a year.

-- +goose Up
CREATE TABLE auth_logs (
    time        timestamptz NOT NULL,
    server_id   bigint      NOT NULL,
    -- The agent's line id (hash of the journal cursor): a resent line is stored once.
    id          bigint      NOT NULL,
    -- SYSLOG_IDENTIFIER: sshd, sshd-session, sudo, su, useradd, systemd-logind...
    identifier  text        NOT NULL,
    pid         integer,
    -- Syslog priority 0 (emerg) … 7 (debug).
    priority    smallint,
    message     text        NOT NULL,
    -- What the line says happened ('' when the agent doesn't know): ssh_login,
    -- ssh_failed, sudo, sudo_failed, su, su_failed, user_created, user_deleted,
    -- user_modified, password_changed, group_created, group_deleted,
    -- group_member_added, group_member_removed.
    event       text        NOT NULL DEFAULT '',
    user_name   text        NOT NULL DEFAULT '',
    remote_addr inet,
    method      text        NOT NULL DEFAULT '',
    target      text        NOT NULL DEFAULT '',
    command     text        NOT NULL DEFAULT '',
    detail      text        NOT NULL DEFAULT '',
    UNIQUE (server_id, time, id)
);
SELECT create_hypertable('auth_logs', by_range('time', INTERVAL '7 days'));
-- The server page's summary and the event filters read by event.
CREATE INDEX auth_logs_event ON auth_logs (server_id, event, time DESC) WHERE event <> '';
ALTER TABLE auth_logs SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'server_id',
    timescaledb.compress_orderby = 'time DESC, id DESC'
);
SELECT add_compression_policy('auth_logs', INTERVAL '7 days');
SELECT add_retention_policy('auth_logs', INTERVAL '365 days');

-- +goose Down
DROP TABLE auth_logs;
