-- name: GetAgentRelease :one
SELECT * FROM agent_releases WHERE version = @version AND arch = @arch;

-- name: InsertAgentRelease :exec
INSERT INTO agent_releases (version, arch, manifest, signature, sha256, size)
VALUES (@version, @arch, @manifest, @signature, @sha256, @size);

-- name: ListAgentReleases :many
SELECT version, arch, sha256, size, created_at FROM agent_releases
ORDER BY created_at DESC, version DESC, arch;

-- name: DeleteAgentRelease :execrows
DELETE FROM agent_releases WHERE version = @version;

-- name: GetRollout :one
SELECT * FROM agent_rollout WHERE id;

-- name: LockRollout :one
-- Serializes claiming update slots, so max_parallel holds under concurrent reports.
SELECT * FROM agent_rollout WHERE id FOR UPDATE;

-- name: SetRollout :exec
UPDATE agent_rollout
SET target_version = @target_version, canary_server_id = sqlc.narg('canary_server_id'),
    max_parallel = @max_parallel, paused = @paused, pause_reason = @pause_reason,
    started_at = sqlc.narg('started_at'), updated_at = now()
WHERE id;

-- name: PauseRollout :execrows
-- Stops a rollout that hit a failure; only the first failure's reason sticks.
UPDATE agent_rollout SET paused = true, pause_reason = @pause_reason, updated_at = now()
WHERE id AND target_version = @target_version AND NOT paused;

-- name: SetServerUpdateStatus :exec
UPDATE servers
SET update_state = @state, update_version = @version, update_error = @error, update_changed_at = sqlc.narg('changed_at')
WHERE id = @id;

-- name: ServerUpdateInfo :one
SELECT name, agent_version, coalesce(host->>'arch', '')::text AS arch,
       update_state, update_version, update_offered_version, update_offered_at
FROM servers WHERE id = @id;

-- name: CountUpdatesInFlight :one
-- Servers holding a slot for the target: offered recently, not there yet, not failed.
SELECT count(*)::int AS in_flight FROM servers
WHERE id <> @exclude_id
  AND update_offered_version = @target_version
  AND update_offered_at > @since
  AND agent_version <> @target_version
  AND NOT (update_version = @target_version AND update_state IN ('failed', 'rolled_back'));

-- name: ClaimUpdate :exec
UPDATE servers SET update_offered_version = @version, update_offered_at = @offered_at WHERE id = @id;

-- name: ServerAgentVersion :one
SELECT agent_version FROM servers WHERE id = @id;

-- name: RolloutServers :many
SELECT id, name, agent_version, (token_hash IS NOT NULL)::boolean AS enrolled,
       coalesce(host->>'arch', '')::text AS arch, last_seen_at,
       update_state, update_version, update_error, update_changed_at,
       update_offered_version, update_offered_at
FROM servers ORDER BY name, id;
