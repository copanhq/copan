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

-- name: EnsureDNSBaseline :exec
-- The first complete snapshot of a DNS check is approved as it is.
INSERT INTO dns_baselines (check_id, records, approved_at) VALUES (@check_id, @records, @at)
ON CONFLICT (check_id) DO NOTHING;

-- name: DNSChecksWithBaselines :many
-- Active DNS checks with a usable current snapshot, and what was approved.
SELECT c.id, c.type, c.target, c.status, c.detail, b.records AS approved, b.approved_at, b.approved_by, b.ignore_addresses
FROM checks c JOIN dns_baselines b ON b.check_id = c.id
WHERE c.active AND c.type IN ('dns', 'dns_zone') AND c.status IN ('ok', 'warn', 'fail');

-- name: DNSBaselinesForChecks :many
SELECT * FROM dns_baselines WHERE check_id = ANY (@check_ids::bigint[]);

-- name: AcceptDNSBaseline :one
-- Approve what a DNS check sees now.
UPDATE dns_baselines b SET records = c.detail->'records', approved_at = @at, approved_by = @approved_by
FROM checks c
WHERE b.check_id = c.id AND c.id = @check_id AND c.detail ? 'records' AND c.status IN ('ok', 'warn', 'fail')
RETURNING b.*;

-- name: SetDNSIgnoreAddresses :one
UPDATE dns_baselines SET ignore_addresses = @ignore_addresses WHERE check_id = @check_id RETURNING *;

-- name: HostingAddrsForDomain :many
-- Addresses the agents report on the servers that serve a hostname.
SELECT DISTINCT a::text AS addr
FROM sites st JOIN servers s ON s.id = st.server_id,
     jsonb_array_elements_text(coalesce(s.host->'addrs', '[]'::jsonb)) AS a
WHERE st.gone_at IS NULL AND @domain::text = ANY (st.domains);
