-- Agent self-update (docs/agent-updates.md): signed releases, the fleet's
-- target version with a canary and a cap on parallel updates, and what each
-- agent says about its update.

-- +goose Up
CREATE TABLE agent_releases (
    version    text        NOT NULL,
    -- GOARCH: amd64, arm64.
    arch       text        NOT NULL,
    -- The manifest exactly as signed on the release machine, and its ed25519
    -- signature. The server can't make either: it has no private key.
    manifest   bytea       NOT NULL,
    signature  bytea       NOT NULL,
    sha256     text        NOT NULL,
    size       bigint      NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (version, arch)
);

-- One row: the rollout. target_version '' = no rollout.
CREATE TABLE agent_rollout (
    id               boolean     PRIMARY KEY DEFAULT true CHECK (id),
    target_version   text        NOT NULL DEFAULT '',
    -- Updated first; the others wait until it runs the target version.
    canary_server_id bigint      REFERENCES servers (id) ON DELETE SET NULL,
    -- At most this many servers updating at once.
    max_parallel     integer     NOT NULL DEFAULT 3 CHECK (max_parallel BETWEEN 1 AND 100),
    paused           boolean     NOT NULL DEFAULT false,
    -- Why it paused by itself: "web-03: rolled back: ...". '' when an admin paused it.
    pause_reason     text        NOT NULL DEFAULT '',
    started_at       timestamptz,
    updated_at       timestamptz NOT NULL DEFAULT now()
);
INSERT INTO agent_rollout DEFAULT VALUES;

ALTER TABLE servers
    -- From the agent's UpdateStatus: idle, downloading, staged, installed,
    -- failed, rolled_back. '' = the agent can't update itself (old, or a
    -- build without release keys).
    ADD COLUMN update_state           text        NOT NULL DEFAULT '',
    ADD COLUMN update_version         text        NOT NULL DEFAULT '',
    ADD COLUMN update_error           text        NOT NULL DEFAULT '',
    ADD COLUMN update_changed_at      timestamptz,
    -- The rollout slot: which version this server was offered, and since
    -- when. Counts against max_parallel until the agent runs it, fails, or
    -- the slot expires.
    ADD COLUMN update_offered_version text        NOT NULL DEFAULT '',
    ADD COLUMN update_offered_at      timestamptz;

-- +goose Down
ALTER TABLE servers
    DROP COLUMN update_state,
    DROP COLUMN update_version,
    DROP COLUMN update_error,
    DROP COLUMN update_changed_at,
    DROP COLUMN update_offered_version,
    DROP COLUMN update_offered_at;
DROP TABLE agent_rollout;
DROP TABLE agent_releases;
