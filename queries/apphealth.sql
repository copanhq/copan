-- name: LiveSitesOfServer :many
SELECT id, path, domains FROM sites WHERE server_id = @server_id AND gone_at IS NULL;

-- name: UpsertAppHealth :execrows
-- A late answer (older than the stored one) changes nothing: 0 rows.
INSERT INTO app_health (
    site_id, url, status, streak, http_status, latency_ms, error, checks, failed_jobs, queue_size,
    scheduler_last_run_at, pending_migrations, debug, environment, checked_at, changed_at
) VALUES (
    @site_id, @url, @status, 1, sqlc.narg('http_status'), sqlc.narg('latency_ms'), @error, @checks,
    sqlc.narg('failed_jobs'), sqlc.narg('queue_size'), sqlc.narg('scheduler_last_run_at'),
    sqlc.narg('pending_migrations'), @debug, @environment, @checked_at, @checked_at
)
ON CONFLICT (site_id) DO UPDATE SET
    url = excluded.url,
    streak = CASE WHEN app_health.status = excluded.status THEN app_health.streak + 1 ELSE 1 END,
    changed_at = CASE WHEN app_health.status = excluded.status THEN app_health.changed_at ELSE excluded.checked_at END,
    status = excluded.status,
    http_status = excluded.http_status,
    latency_ms = excluded.latency_ms,
    error = excluded.error,
    checks = excluded.checks,
    failed_jobs = excluded.failed_jobs,
    queue_size = excluded.queue_size,
    scheduler_last_run_at = excluded.scheduler_last_run_at,
    pending_migrations = excluded.pending_migrations,
    debug = excluded.debug,
    environment = excluded.environment,
    checked_at = excluded.checked_at
WHERE excluded.checked_at > app_health.checked_at;

-- name: InsertAppHealthRun :exec
INSERT INTO app_health_runs (time, site_id, status, latency_ms, failed_jobs, queue_size)
VALUES (@time, @site_id, @status, sqlc.narg('latency_ms'), sqlc.narg('failed_jobs'), sqlc.narg('queue_size'));

-- name: GetAppHealth :one
SELECT * FROM app_health WHERE site_id = @site_id;

-- name: FreshAppHealth :many
-- Answers since @since for live sites: what the alert rules judge. An older
-- one means the agent stopped polling (health_url removed, agent silent,
-- which has its own alert): not this site's app being down.
SELECT h.*, s.domains, s.path, s.server_id
FROM app_health h JOIN sites s ON s.id = h.site_id AND s.gone_at IS NULL
WHERE h.checked_at >= @since
ORDER BY h.site_id;

-- name: FailedJobsGrowth :many
-- Per live site, the first and the last failed_jobs reported since @since.
SELECT r.site_id, s.domains, s.path, s.server_id,
       (array_agg(r.failed_jobs ORDER BY r.time))[1]::bigint      AS first,
       (array_agg(r.failed_jobs ORDER BY r.time DESC))[1]::bigint AS last,
       min(r.time)::timestamptz                                   AS first_at,
       max(r.time)::timestamptz                                   AS last_at
FROM app_health_runs r JOIN sites s ON s.id = r.site_id AND s.gone_at IS NULL
WHERE r.time >= @since AND r.failed_jobs IS NOT NULL
GROUP BY r.site_id, s.domains, s.path, s.server_id;
