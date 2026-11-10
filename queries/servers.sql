-- name: CreateServer :one
INSERT INTO servers (name) VALUES (@name) RETURNING id;

-- name: CreateEnrollment :exec
INSERT INTO enrollments (token_hash, server_id, expires_at)
VALUES (@token_hash, @server_id, @expires_at);

-- name: LockEnrollment :one
-- Locks the row so two Register calls with the same token can't both succeed.
SELECT server_id, expires_at, used_at FROM enrollments
WHERE token_hash = @token_hash
FOR UPDATE;

-- name: UseEnrollment :exec
UPDATE enrollments SET used_at = @used_at WHERE token_hash = @token_hash;

-- name: SetServerToken :exec
UPDATE servers
SET token_hash = @token_hash, machine_id = @machine_id, hostname = @hostname
WHERE id = @id;

-- name: ServerByTokenHash :one
SELECT id, name FROM servers WHERE token_hash = @token_hash;

-- name: TouchServer :exec
UPDATE servers
SET last_seen_at = @seen_at, agent_version = @agent_version,
    machine_id = CASE WHEN @machine_id::text = '' THEN machine_id ELSE @machine_id::text END
WHERE id = @id;

-- name: UpdateServerHost :execrows
-- Only a newer snapshot wins: envelopes from the agent's queue can arrive late.
UPDATE servers
SET host = @host, host_at = @host_at, hostname = @hostname
WHERE id = @id AND (host_at IS NULL OR host_at < @host_at);

-- name: GetServer :one
SELECT * FROM servers WHERE id = @id;

-- name: ListServers :many
SELECT id, name, hostname, agent_version, last_seen_at, created_at
FROM servers ORDER BY name, id;

-- name: UpdateServerInventory :execrows
UPDATE servers
SET inventory_warnings = @warnings, inventory_at = @inventory_at
WHERE id = @id AND (inventory_at IS NULL OR inventory_at < @inventory_at);
