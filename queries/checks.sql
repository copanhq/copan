-- name: ListLiveDomains :many
-- Domains of sites still present on their server; patterns aren't probe-able.
SELECT DISTINCT unnest(domains)::text AS domain FROM sites WHERE gone_at IS NULL ORDER BY 1;

-- name: UpsertCheckTargets :exec
INSERT INTO checks (target, type)
SELECT unnest(@targets::text[]), unnest(@types::text[])
ON CONFLICT (target, type) DO UPDATE SET active = true WHERE checks.active = false;

-- name: DeactivateChecks :execrows
-- Checks whose target no live site uses any more.
UPDATE checks SET active = false
WHERE active
  AND (target, type) NOT IN (SELECT unnest(@targets::text[]), unnest(@types::text[]));

-- name: ListActiveChecks :many
SELECT * FROM checks WHERE active ORDER BY type, target;

-- name: GetCheck :one
SELECT * FROM checks WHERE id = @id;

-- name: UpdateCheckResult :exec
UPDATE checks SET
    status = @status,
    fail_count = CASE WHEN @status::text = 'fail' THEN fail_count + 1 ELSE 0 END,
    message = @message,
    detail = @detail,
    checked_at = @checked_at,
    changed_at = CASE WHEN status <> @status::text THEN @checked_at ELSE changed_at END
WHERE id = @id;

-- name: InsertCheckRun :exec
INSERT INTO check_runs (time, check_id, status, latency_ms, http_status)
VALUES (@time, @check_id, @status, @latency_ms, @http_status);
