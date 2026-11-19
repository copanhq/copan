-- Queries behind the default alert rules (internal/server/alerts).

-- name: SilentServers :many
-- Enrolled servers whose agent reported before but not since @since.
SELECT id, name, hostname, last_seen_at FROM servers
WHERE token_hash IS NOT NULL AND last_seen_at IS NOT NULL AND last_seen_at < @since;

-- name: FailingChecks :many
SELECT * FROM checks
WHERE active AND type = @type AND status = ANY (@statuses::text[]) AND fail_count >= @min_fails;

-- name: ChecksWithStatus :many
SELECT * FROM checks WHERE active AND type = @type AND status = ANY (@statuses::text[]);

-- name: FullDisks :many
-- Latest disk usage per (server, mount, metric) within the window; the rule applies the threshold.
SELECT DISTINCT ON (m.server_id, m.tag, m.name)
       m.server_id, s.name AS server_name, m.tag AS mount, m.name, m.value
FROM metrics m JOIN servers s ON s.id = m.server_id
WHERE m.time > @since AND m.name IN ('disk.used_pct', 'disk.inodes_used_pct')
ORDER BY m.server_id, m.tag, m.name, m.time DESC;

-- name: LoadVsCores :many
-- Average 1-minute load over the window vs. the server's logical CPUs. The
-- rule ignores servers whose samples don't cover most of the window.
SELECT l.server_id, s.name AS server_name,
       avg(l.value)::double precision AS avg_load,
       max(c.value)::double precision AS cores,
       min(l.time)::timestamptz AS first_sample
FROM metrics l
JOIN servers s ON s.id = l.server_id
JOIN LATERAL (
    SELECT value FROM metrics c
    WHERE c.server_id = l.server_id AND c.name = 'cpu.cores' AND c.time > @since
    ORDER BY c.time DESC LIMIT 1
) c ON true
WHERE l.name = 'load.1' AND l.time > @since
GROUP BY l.server_id, s.name;

-- name: FailedServices :many
-- Watched systemd units in 'failed' state, from each server's latest host snapshot.
SELECT s.id AS server_id, s.name AS server_name,
       (svc->>'unit')::text AS unit, coalesce((svc->>'restarts')::int, 0)::int AS restarts
FROM servers s, jsonb_array_elements(coalesce(s.host->'services', '[]'::jsonb)) AS svc
WHERE svc->>'active' = 'failed';

-- name: MetricAverages :many
-- Average per (server, metric, tag) over the window, and the span its samples
-- cover: the rule only judges full, fresh windows and applies the thresholds.
SELECT m.server_id, s.name AS server_name, m.name, m.tag,
       avg(m.value)::double precision AS avg_value,
       min(m.time)::timestamptz AS first_sample,
       max(m.time)::timestamptz AS last_sample
FROM metrics m JOIN servers s ON s.id = m.server_id
WHERE m.time > @since AND m.name = ANY (@names::text[])
GROUP BY m.server_id, s.name, m.name, m.tag;
