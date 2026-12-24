-- The agent is a Debian package now and upgrades from the apt repository at
-- /apt (docs/agent-releases.md): the server no longer rolls out releases, so
-- everything 00013_agent_updates.sql added goes.

-- +goose Up
ALTER TABLE servers
    DROP COLUMN update_state,
    DROP COLUMN update_version,
    DROP COLUMN update_error,
    DROP COLUMN update_changed_at,
    DROP COLUMN update_offered_version,
    DROP COLUMN update_offered_at;
DROP TABLE agent_rollout;
DROP TABLE agent_releases;

-- +goose Down
CREATE TABLE agent_releases (
    version    text        NOT NULL,
    arch       text        NOT NULL,
    manifest   bytea       NOT NULL,
    signature  bytea       NOT NULL,
    sha256     text        NOT NULL,
    size       bigint      NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (version, arch)
);
CREATE TABLE agent_rollout (
    id               boolean     PRIMARY KEY DEFAULT true CHECK (id),
    target_version   text        NOT NULL DEFAULT '',
    canary_server_id bigint      REFERENCES servers (id) ON DELETE SET NULL,
    max_parallel     integer     NOT NULL DEFAULT 3 CHECK (max_parallel BETWEEN 1 AND 100),
    paused           boolean     NOT NULL DEFAULT false,
    pause_reason     text        NOT NULL DEFAULT '',
    started_at       timestamptz,
    updated_at       timestamptz NOT NULL DEFAULT now()
);
INSERT INTO agent_rollout DEFAULT VALUES;
ALTER TABLE servers
    ADD COLUMN update_state           text        NOT NULL DEFAULT '',
    ADD COLUMN update_version         text        NOT NULL DEFAULT '',
    ADD COLUMN update_error           text        NOT NULL DEFAULT '',
    ADD COLUMN update_changed_at      timestamptz,
    ADD COLUMN update_offered_version text        NOT NULL DEFAULT '',
    ADD COLUMN update_offered_at      timestamptz;
