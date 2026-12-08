-- name: UpsertNginxTraffic :exec
-- A minute is sent once; a resend (agent crash between queueing and saving
-- its offsets) carries the same numbers and replaces the row.
INSERT INTO nginx_traffic (
    time, server_id, vhost, requests, status_2xx, status_3xx, status_4xx, status_5xx, bytes,
    rt_count, rt_p50, rt_p95, rt_p99, urt_count, urt_p50, urt_p95, urt_p99
) VALUES (
    @time, @server_id, @vhost, @requests, @status_2xx, @status_3xx, @status_4xx, @status_5xx, @bytes,
    sqlc.narg('rt_count'), sqlc.narg('rt_p50'), sqlc.narg('rt_p95'), sqlc.narg('rt_p99'),
    sqlc.narg('urt_count'), sqlc.narg('urt_p50'), sqlc.narg('urt_p95'), sqlc.narg('urt_p99')
)
ON CONFLICT (server_id, vhost, time) DO UPDATE SET
    requests = excluded.requests, status_2xx = excluded.status_2xx, status_3xx = excluded.status_3xx,
    status_4xx = excluded.status_4xx, status_5xx = excluded.status_5xx, bytes = excluded.bytes,
    rt_count = excluded.rt_count, rt_p50 = excluded.rt_p50, rt_p95 = excluded.rt_p95, rt_p99 = excluded.rt_p99,
    urt_count = excluded.urt_count, urt_p50 = excluded.urt_p50, urt_p95 = excluded.urt_p95, urt_p99 = excluded.urt_p99;

-- name: InsertNginxLogs :execrows
-- One envelope's lines in one statement. Arrays can't carry NULLs through
-- sqlc, so the absent values come as sentinels: '' address, status 0,
-- bytes and durations -1.
INSERT INTO nginx_logs (time, server_id, id, kind, file, vhost, remote_addr, method, uri,
                        status, bytes, request_ms, upstream_ms, level, message, line)
SELECT x.t, @server_id, x.id, x.kind, x.file, x.vhost, nullif(x.addr, '')::inet, x.method, x.uri,
       nullif(x.status, 0), nullif(x.bytes, -1), nullif(x.rq, -1), nullif(x.up, -1), x.level, x.message, x.line
FROM (SELECT unnest(@times::timestamptz[]) AS t, unnest(@ids::bigint[]) AS id, unnest(@kinds::text[]) AS kind,
             unnest(@files::text[]) AS file, unnest(@vhosts::text[]) AS vhost, unnest(@addrs::text[]) AS addr,
             unnest(@methods::text[]) AS method, unnest(@uris::text[]) AS uri, unnest(@statuses::smallint[]) AS status,
             unnest(@bytes::bigint[]) AS bytes, unnest(@request_ms::real[]) AS rq, unnest(@upstream_ms::real[]) AS up,
             unnest(@levels::text[]) AS level, unnest(@messages::text[]) AS message, unnest(@lines::text[]) AS line) AS x
ON CONFLICT (server_id, time, id) DO NOTHING;

-- name: NginxTrafficSeries :many
-- Requests summed into buckets over the vhosts; percentiles averaged over
-- the bucket's minutes, weighted by how many requests each had (an
-- approximation: exact percentiles of a day would need every request).
-- @all_vhosts false limits to @allowed (a user who sees some sites only);
-- an empty @vhosts means every vhost.
SELECT time_bucket((@bucket::text)::interval, time)::timestamptz AS t,
       sum(requests)::bigint   AS requests,
       sum(status_2xx)::bigint AS status_2xx,
       sum(status_3xx)::bigint AS status_3xx,
       sum(status_4xx)::bigint AS status_4xx,
       sum(status_5xx)::bigint AS status_5xx,
       sum(bytes)::bigint      AS bytes,
       -- Weighted sums; the API divides by the counts (0: no such variable).
       coalesce(sum(rt_count), 0)::bigint             AS rt_count,
       coalesce(sum(rt_p50 * rt_count), 0)::float8    AS rt_p50_sum,
       coalesce(sum(rt_p95 * rt_count), 0)::float8    AS rt_p95_sum,
       coalesce(sum(rt_p99 * rt_count), 0)::float8    AS rt_p99_sum,
       coalesce(sum(urt_count), 0)::bigint            AS urt_count,
       coalesce(sum(urt_p50 * urt_count), 0)::float8  AS urt_p50_sum,
       coalesce(sum(urt_p95 * urt_count), 0)::float8  AS urt_p95_sum,
       coalesce(sum(urt_p99 * urt_count), 0)::float8  AS urt_p99_sum
FROM nginx_traffic
WHERE server_id = @server_id AND time > @since
  AND (@all_vhosts::bool OR vhost = ANY (@allowed::text[]))
  AND (cardinality(@vhosts::text[]) = 0 OR vhost = ANY (@vhosts::text[]))
GROUP BY 1 ORDER BY 1;

-- name: NginxVHosts :many
-- Per vhost totals since @since, busiest first.
SELECT vhost,
       sum(requests)::bigint   AS requests,
       sum(status_4xx)::bigint AS status_4xx,
       sum(status_5xx)::bigint AS status_5xx,
       sum(bytes)::bigint      AS bytes,
       coalesce(sum(rt_count), 0)::bigint          AS rt_count,
       coalesce(sum(rt_p95 * rt_count), 0)::float8 AS rt_p95_sum,
       max(time)::timestamptz  AS last_minute
FROM nginx_traffic
WHERE server_id = @server_id AND time > @since
  AND (@all_vhosts::bool OR vhost = ANY (@allowed::text[]))
GROUP BY vhost
ORDER BY sum(requests) DESC, vhost;

-- name: NginxErrorGroups :many
-- error_log entries at @levels since @since grouped by message, most
-- recent first.
SELECT vhost, level, message, count(*)::bigint AS count,
       min(time)::timestamptz AS first_at, max(time)::timestamptz AS last_at
FROM nginx_logs
WHERE server_id = @server_id AND kind = 'error' AND message <> '' AND time > @since
  AND level = ANY (@levels::text[])
  AND (@all_vhosts::bool OR vhost = ANY (@allowed::text[]))
  AND (cardinality(@vhosts::text[]) = 0 OR vhost = ANY (@vhosts::text[]))
GROUP BY vhost, level, message
ORDER BY max(time) DESC
LIMIT @lim;

-- name: SearchNginxLogs :many
-- Lines of one server matching a parsed query (api.logQuery), newest
-- first, before the cursor (@before_time, @before_id). Every filter is
-- off when its array is empty or its value NULL; values in one array are
-- alternatives, filters all apply. Status classes come expanded (5xx: 500…599).
-- Patterns are LIKE (vhost, uri, file)
-- and ILIKE (terms, excl) patterns, escaped by the caller.
SELECT time, id, kind, file, vhost, coalesce(host(remote_addr), '')::text AS remote_addr, method, uri,
       status, bytes, request_ms, upstream_ms, level, message, line
FROM nginx_logs
WHERE server_id = @server_id AND time >= @since AND time < @until
  AND (@all_vhosts::bool OR vhost = ANY (@allowed::text[]))
  AND (@kind::text = '' OR kind = @kind::text)
  AND (cardinality(@vhosts::text[]) = 0 OR vhost LIKE ANY (@vhosts::text[]))
  AND (cardinality(@statuses::int[]) = 0 OR status = ANY (@statuses::int[]))
  AND (cardinality(@methods::text[]) = 0 OR method = ANY (@methods::text[]))
  AND (cardinality(@nets::text[]) = 0 OR remote_addr <<= ANY ((@nets::text[])::inet[]))
  AND (cardinality(@uris::text[]) = 0 OR uri LIKE ANY (@uris::text[]))
  AND (cardinality(@levels::text[]) = 0 OR level = ANY (@levels::text[]))
  AND (cardinality(@files::text[]) = 0 OR file LIKE ANY (@files::text[]))
  AND (sqlc.narg('min_ms')::real IS NULL OR request_ms >= sqlc.narg('min_ms')::real)
  AND (sqlc.narg('max_ms')::real IS NULL OR request_ms <= sqlc.narg('max_ms')::real)
  AND line ILIKE ALL (@terms::text[])
  AND NOT (line ILIKE ANY (@excl::text[]))
  AND (sqlc.narg('before_time')::timestamptz IS NULL
       OR (time, id) < (sqlc.narg('before_time')::timestamptz, sqlc.narg('before_id')::bigint))
ORDER BY time DESC, id DESC
LIMIT @lim;

-- name: NginxLogHistogram :many
-- How many lines SearchNginxLogs matches per bucket (same filters, no
-- cursor), split the way the chart colours them.
SELECT time_bucket((@bucket::text)::interval, time)::timestamptz AS t,
       count(*)::bigint                                                 AS total,
       count(*) FILTER (WHERE kind = 'access' AND status BETWEEN 400 AND 499)::bigint AS status_4xx,
       count(*) FILTER (WHERE kind = 'access' AND status BETWEEN 500 AND 599)::bigint AS status_5xx,
       count(*) FILTER (WHERE kind = 'error')::bigint                   AS errors
FROM nginx_logs
WHERE server_id = @server_id AND time >= @since AND time < @until
  AND (@all_vhosts::bool OR vhost = ANY (@allowed::text[]))
  AND (@kind::text = '' OR kind = @kind::text)
  AND (cardinality(@vhosts::text[]) = 0 OR vhost LIKE ANY (@vhosts::text[]))
  AND (cardinality(@statuses::int[]) = 0 OR status = ANY (@statuses::int[]))
  AND (cardinality(@methods::text[]) = 0 OR method = ANY (@methods::text[]))
  AND (cardinality(@nets::text[]) = 0 OR remote_addr <<= ANY ((@nets::text[])::inet[]))
  AND (cardinality(@uris::text[]) = 0 OR uri LIKE ANY (@uris::text[]))
  AND (cardinality(@levels::text[]) = 0 OR level = ANY (@levels::text[]))
  AND (cardinality(@files::text[]) = 0 OR file LIKE ANY (@files::text[]))
  AND (sqlc.narg('min_ms')::real IS NULL OR request_ms >= sqlc.narg('min_ms')::real)
  AND (sqlc.narg('max_ms')::real IS NULL OR request_ms <= sqlc.narg('max_ms')::real)
  AND line ILIKE ALL (@terms::text[])
  AND NOT (line ILIKE ANY (@excl::text[]))
GROUP BY 1 ORDER BY 1;

-- name: NginxErrorRates :many
-- Per server and vhost, requests and 5xx answers in the minutes since @since.
SELECT t.server_id, sv.name AS server_name, t.vhost,
       sum(t.requests)::bigint   AS requests,
       sum(t.status_5xx)::bigint AS errors,
       max(t.time)::timestamptz  AS last_minute
FROM nginx_traffic t JOIN servers sv ON sv.id = t.server_id
WHERE t.time >= @since
GROUP BY t.server_id, sv.name, t.vhost
ORDER BY t.server_id, t.vhost;

-- name: NginxTopIPs :many
-- Clients of one server's access logs in [@since, @until), most requests
-- first, with their 4xx/5xx counts. Scope and @vhosts as NginxTrafficSeries.
SELECT host(remote_addr)::text AS ip,
       count(*)::bigint                                              AS requests,
       count(*) FILTER (WHERE status BETWEEN 400 AND 499)::bigint    AS status_4xx,
       count(*) FILTER (WHERE status BETWEEN 500 AND 599)::bigint    AS status_5xx,
       coalesce(sum(bytes), 0)::bigint                               AS bytes,
       count(DISTINCT vhost)::bigint                                 AS vhosts,
       min(time)::timestamptz                                        AS first_at,
       max(time)::timestamptz                                        AS last_at
FROM nginx_logs
WHERE server_id = @server_id AND kind = 'access' AND remote_addr IS NOT NULL
  AND time >= @since AND time < @until
  AND (@all_vhosts::bool OR vhost = ANY (@allowed::text[]))
  AND (cardinality(@vhosts::text[]) = 0 OR vhost = ANY (@vhosts::text[]))
GROUP BY remote_addr
ORDER BY count(*) DESC, remote_addr
LIMIT @lim;

-- name: NginxTopIPsByStatus :many
-- For each response status seen since @since: how many requests got it,
-- from how many clients, and its @per_status busiest clients.
WITH per_ip AS (
    SELECT status, remote_addr, count(*) AS requests, max(time) AS last_at,
           sum(count(*)) OVER (PARTITION BY status) AS status_requests,
           count(*) OVER (PARTITION BY status)      AS status_ips,
           row_number() OVER (PARTITION BY status ORDER BY count(*) DESC, remote_addr) AS rn
    FROM nginx_logs
    WHERE server_id = @server_id AND kind = 'access' AND remote_addr IS NOT NULL AND status IS NOT NULL
      AND time >= @since AND time < @until
      AND (@all_vhosts::bool OR vhost = ANY (@allowed::text[]))
      AND (cardinality(@vhosts::text[]) = 0 OR vhost = ANY (@vhosts::text[]))
    GROUP BY status, remote_addr
)
SELECT status::int AS status, host(remote_addr)::text AS ip, requests::bigint AS requests,
       status_requests::bigint AS status_requests, status_ips::bigint AS status_ips,
       last_at::timestamptz AS last_at
FROM per_ip
WHERE rn <= @per_status::bigint
ORDER BY status, requests DESC, remote_addr;
