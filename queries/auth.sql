-- Auth logs (internal/server/ingest/authlogs.go, internal/server/api/authlogs.go).

-- name: InsertAuthLogs :execrows
-- One envelope's lines in one statement. Arrays can't carry NULLs through
-- sqlc: pid 0, priority -1 and '' address are none.
INSERT INTO auth_logs (time, server_id, id, identifier, pid, priority, message,
                       event, user_name, remote_addr, method, target, command, detail)
SELECT x.t, @server_id, x.id, x.ident, nullif(x.pid, 0), nullif(x.prio, -1), x.message,
       x.event, x.user_name, nullif(x.addr, '')::inet, x.method, x.target, x.command, x.detail
FROM (SELECT unnest(@times::timestamptz[]) AS t, unnest(@ids::bigint[]) AS id, unnest(@idents::text[]) AS ident,
             unnest(@pids::int[]) AS pid, unnest(@priorities::smallint[]) AS prio, unnest(@messages::text[]) AS message,
             unnest(@events::text[]) AS event, unnest(@users::text[]) AS user_name, unnest(@addrs::text[]) AS addr,
             unnest(@methods::text[]) AS method, unnest(@targets::text[]) AS target, unnest(@commands::text[]) AS command,
             unnest(@details::text[]) AS detail) AS x
ON CONFLICT (server_id, time, id) DO NOTHING;

-- name: SearchAuthLogs :many
-- Lines of one server matching a parsed query (api.authQuery), newest
-- first, before the cursor (@before_time, @before_id). Every filter is off
-- when its array is empty; values in one array are alternatives, filters
-- all apply. users, idents: LIKE patterns; terms, excl: ILIKE patterns on
-- "identifier: message", escaped by the caller.
SELECT time, id, identifier, pid, priority, message, event, user_name,
       coalesce(host(remote_addr), '')::text AS remote_addr, method, target, command, detail
FROM auth_logs
WHERE server_id = @server_id AND time >= @since AND time < @until
  AND (cardinality(@events::text[]) = 0 OR event = ANY (@events::text[]))
  AND (cardinality(@users::text[]) = 0 OR user_name LIKE ANY (@users::text[]))
  AND (cardinality(@nets::text[]) = 0 OR remote_addr <<= ANY ((@nets::text[])::inet[]))
  AND (cardinality(@idents::text[]) = 0 OR identifier LIKE ANY (@idents::text[]))
  AND (identifier || ': ' || message) ILIKE ALL (@terms::text[])
  AND NOT ((identifier || ': ' || message) ILIKE ANY (@excl::text[]))
  AND (sqlc.narg('before_time')::timestamptz IS NULL
       OR (time, id) < (sqlc.narg('before_time')::timestamptz, sqlc.narg('before_id')::bigint))
ORDER BY time DESC, id DESC
LIMIT @lim;

-- name: AuthLogHistogram :many
-- How many lines SearchAuthLogs matches per bucket (same filters, no
-- cursor), split the way the chart colours them.
SELECT time_bucket((@bucket::text)::interval, time)::timestamptz AS t,
       count(*)::bigint                                                                  AS total,
       count(*) FILTER (WHERE event IN ('ssh_failed', 'sudo_failed', 'su_failed'))::bigint AS failed,
       count(*) FILTER (WHERE event IN ('ssh_login', 'su'))::bigint                       AS logins,
       count(*) FILTER (WHERE event = 'sudo')::bigint                                     AS sudo
FROM auth_logs
WHERE server_id = @server_id AND time >= @since AND time < @until
  AND (cardinality(@events::text[]) = 0 OR event = ANY (@events::text[]))
  AND (cardinality(@users::text[]) = 0 OR user_name LIKE ANY (@users::text[]))
  AND (cardinality(@nets::text[]) = 0 OR remote_addr <<= ANY ((@nets::text[])::inet[]))
  AND (cardinality(@idents::text[]) = 0 OR identifier LIKE ANY (@idents::text[]))
  AND (identifier || ': ' || message) ILIKE ALL (@terms::text[])
  AND NOT ((identifier || ': ' || message) ILIKE ANY (@excl::text[]))
GROUP BY 1 ORDER BY 1;

-- name: AuthEventCounts :many
-- Events of one server since @since, by type.
SELECT event, count(*)::bigint AS count
FROM auth_logs
WHERE server_id = @server_id AND time > @since AND event <> ''
GROUP BY event
ORDER BY event;

-- name: AuthRecentEvents :many
-- The latest events since @since that are about access, not noise:
-- everything but failed SSH attempts (those are counted and grouped by
-- address instead).
SELECT time, id, identifier, event, user_name, coalesce(host(remote_addr), '')::text AS remote_addr,
       method, target, command, detail
FROM auth_logs
WHERE server_id = @server_id AND time > @since AND event <> '' AND event <> 'ssh_failed'
ORDER BY time DESC, id DESC
LIMIT @lim;

-- name: AuthFailedSources :many
-- Addresses with the most failed SSH attempts since @since, and up to five
-- of the user names they tried.
SELECT host(remote_addr)::text AS remote_addr, count(*)::bigint AS attempts,
       (array_agg(DISTINCT user_name))[1:5]::text[] AS users,
       max(time)::timestamptz AS last_at
FROM auth_logs
WHERE server_id = @server_id AND time > @since AND event = 'ssh_failed' AND remote_addr IS NOT NULL
GROUP BY remote_addr
ORDER BY count(*) DESC, remote_addr
LIMIT @lim;
