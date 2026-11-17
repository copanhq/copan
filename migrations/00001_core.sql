-- Core fleet schema: servers and their enrollment, the latest host snapshot,
-- sites and packages from inventories, deploys, and the metrics hypertable.

-- +goose Up
CREATE EXTENSION IF NOT EXISTS timescaledb;

CREATE TABLE servers (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name          text        NOT NULL,
    -- sha256 of the long-lived copan_… token; NULL until the agent enrolls.
    token_hash    bytea       UNIQUE,
    machine_id    text        NOT NULL DEFAULT '',
    hostname      text        NOT NULL DEFAULT '',
    agent_version text        NOT NULL DEFAULT '',
    -- Latest Host snapshot (protojson) and its collected_at: last write wins by
    -- collected_at, so a late envelope from the agent's queue can't regress it.
    host          jsonb,
    host_at       timestamptz,
    -- Host-level discovery warnings from the newest inventory (nginx parse
    -- problems etc.) and that inventory's collected_at.
    inventory_warnings text[] NOT NULL DEFAULT '{}',
    inventory_at       timestamptz,
    last_seen_at  timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE enrollments (
    -- sha256 of the one-time enroll_… token.
    token_hash bytea       PRIMARY KEY,
    server_id  bigint      NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    used_at    timestamptz
);

CREATE TABLE sites (
    id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    server_id         bigint      NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    -- Stable identity within a server: the app path, or for path-less sites
    -- "nopath:<first domain>|<first backend>" (see ingest.siteKey).
    key               text        NOT NULL,
    domains           text[]      NOT NULL,
    patterns          text[]      NOT NULL DEFAULT '{}',
    path              text        NOT NULL DEFAULT '',
    stack             text        NOT NULL,
    runtime           jsonb       NOT NULL DEFAULT '{}',
    framework_version text        NOT NULL DEFAULT '',
    lock_hash         text        NOT NULL DEFAULT '',
    -- Everything else from the agent's Site (backends, source, warnings,
    -- nginx_files, ...) as protojson, until a screen needs to query it.
    detail            jsonb       NOT NULL DEFAULT '{}',
    -- collected_at of the newest inventory that contained the site.
    seen_at           timestamptz NOT NULL,
    -- Set when a newer inventory no longer lists it; cleared if it comes back.
    gone_at           timestamptz,
    UNIQUE (server_id, key)
);

CREATE TABLE packages (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    purl      text NOT NULL UNIQUE,
    ecosystem text NOT NULL,
    name      text NOT NULL,
    version   text NOT NULL
);
CREATE INDEX packages_name ON packages (ecosystem, name);

CREATE TABLE site_packages (
    site_id    bigint  NOT NULL REFERENCES sites (id) ON DELETE CASCADE,
    package_id bigint  NOT NULL REFERENCES packages (id),
    direct     boolean NOT NULL,
    dev        boolean NOT NULL,
    PRIMARY KEY (site_id, package_id)
);
CREATE INDEX site_packages_package ON site_packages (package_id);

-- A lock_hash change between two inventories: dependencies were deployed.
CREATE TABLE deploys (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    site_id     bigint      NOT NULL REFERENCES sites (id) ON DELETE CASCADE,
    detected_at timestamptz NOT NULL,
    old_hash    text        NOT NULL,
    new_hash    text        NOT NULL
);
CREATE INDEX deploys_site ON deploys (site_id, detected_at DESC);

CREATE TABLE metrics (
    time      timestamptz      NOT NULL,
    server_id bigint           NOT NULL,
    name      text             NOT NULL,
    -- Mount point for disk.*, interface for net.*, '' otherwise.
    tag       text             NOT NULL DEFAULT '',
    value     double precision NOT NULL
);
SELECT create_hypertable('metrics', by_range('time', INTERVAL '1 day'));
CREATE INDEX metrics_series ON metrics (server_id, name, tag, time DESC);
ALTER TABLE metrics SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'server_id, name, tag',
    timescaledb.compress_orderby = 'time DESC'
);
SELECT add_compression_policy('metrics', INTERVAL '7 days');
SELECT add_retention_policy('metrics', INTERVAL '365 days');

-- Idempotency: the agent retries until it sees an envelope in accepted_ids,
-- so the same envelope can arrive twice. Pruned after 14 days.
CREATE TABLE ingested_envelopes (
    server_id   bigint      NOT NULL,
    envelope_id text        NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, envelope_id)
);
CREATE INDEX ingested_envelopes_received ON ingested_envelopes (received_at);

-- +goose Down
DROP TABLE ingested_envelopes;
DROP TABLE metrics;
DROP TABLE deploys;
DROP TABLE site_packages;
DROP TABLE packages;
DROP TABLE sites;
DROP TABLE enrollments;
DROP TABLE servers;
