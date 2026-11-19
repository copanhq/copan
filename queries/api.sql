-- Read models for the dashboard API (internal/server/api).

-- name: ServersOverview :many
-- Scoped: servers hosting a site in scope, counting only what is in scope.
SELECT s.id, s.name, s.hostname, s.agent_version, s.last_seen_at, s.created_at,
       s.update_state, s.update_version, s.update_error, s.update_changed_at,
       (s.token_hash IS NOT NULL)::boolean AS enrolled,
       coalesce(s.host->'os'->>'prettyName', '')::text AS os,
       coalesce(s.host->'nginx'->>'product', '')::text AS nginx_product,
       coalesce(s.host->'nginx'->>'version', '')::text AS nginx_version,
       coalesce((s.host->'nginx'->>'modsecurity')::boolean, false)::boolean AS modsecurity,
       -- on: running with a jail; no_jails: running, bans nothing; unknown: no systemd state; "": not installed
       (CASE WHEN s.host->'fail2ban' IS NULL THEN ''
             WHEN coalesce(s.host->'fail2ban'->>'active', '') = '' THEN 'unknown'
             WHEN s.host->'fail2ban'->>'active' <> 'active' THEN 'off'
             WHEN jsonb_array_length(coalesce(s.host->'fail2ban'->'jails', '[]'::jsonb)) = 0 THEN 'no_jails'
             ELSE 'on' END)::text AS fail2ban,
       coalesce(s.host->'fail2ban'->>'version', '')::text AS fail2ban_version,
       (SELECT count(*) FROM sites x WHERE x.server_id = s.id AND x.gone_at IS NULL
          AND (@all_sites::boolean OR x.id = ANY (@site_ids::bigint[])))::int AS sites,
       (SELECT count(*) FROM alerts a WHERE a.server_id = s.id AND a.state = 'open' AND a.severity = 'critical'
          AND alert_in_scope(a.subject, @all_sites::boolean, @server_ids::bigint[], @check_ids::bigint[], @site_ids::bigint[]))::int AS critical,
       (SELECT count(*) FROM alerts a WHERE a.server_id = s.id AND a.state = 'open' AND a.severity = 'warning'
          AND alert_in_scope(a.subject, @all_sites::boolean, @server_ids::bigint[], @check_ids::bigint[], @site_ids::bigint[]))::int AS warning
FROM servers s
WHERE @all_sites::boolean OR s.id = ANY (@server_ids::bigint[])
ORDER BY s.name, s.id;

-- name: LatestMetrics :many
-- Latest value of each (metric, tag) of a server in the last 10 minutes.
SELECT DISTINCT ON (name, tag) name, tag, value, time
FROM metrics
WHERE server_id = @server_id AND time > now() - interval '10 minutes'
ORDER BY name, tag, time DESC;

-- name: MetricSeries :many
-- One metric of one server, averaged into buckets (time_bucket), oldest first.
SELECT time_bucket((@bucket::text)::interval, time)::timestamptz AS t, tag,
       avg(value)::double precision AS value
FROM metrics
WHERE server_id = @server_id AND name = @name AND time > @since
GROUP BY 1, 2
ORDER BY 1, 2;

-- name: LiveSites :many
SELECT s.*, srv.name AS server_name
FROM sites s JOIN servers srv ON srv.id = s.server_id
WHERE s.gone_at IS NULL AND (@all_sites::boolean OR s.id = ANY (@site_ids::bigint[]))
ORDER BY s.domains[1], s.id;

-- name: GetSite :one
SELECT s.*, srv.name AS server_name FROM sites s JOIN servers srv ON srv.id = s.server_id WHERE s.id = @id;

-- name: ChecksForTargets :many
SELECT * FROM checks WHERE target = ANY (@targets::text[]) ORDER BY type, target;

-- name: CheckRunSeries :many
SELECT time_bucket((@bucket::text)::interval, time)::timestamptz AS t,
       coalesce(sum(latency_ms), 0)::bigint AS latency_sum,
       count(latency_ms)::int AS latency_runs,
       count(*) FILTER (WHERE status = 'fail')::int AS fails,
       count(*)::int AS runs
FROM check_runs
WHERE check_id = @check_id AND time > @since
GROUP BY 1 ORDER BY 1;

-- name: AlertsForServer :many
SELECT * FROM alerts
WHERE server_id = @server_id AND state = 'open' AND alert_in_scope(subject, @all_sites::boolean, @server_ids::bigint[], @check_ids::bigint[], @site_ids::bigint[])
ORDER BY opened_at DESC;

-- name: AlertsPage :many
SELECT * FROM alerts
WHERE (@state::text = '' OR state = @state::text) AND alert_in_scope(subject, @all_sites::boolean, @server_ids::bigint[], @check_ids::bigint[], @site_ids::bigint[])
ORDER BY opened_at DESC
LIMIT @lim;

-- name: DeliveriesForAlerts :many
SELECT d.*, c.name AS channel_name FROM alert_deliveries d JOIN alert_channels c ON c.id = d.channel_id
WHERE d.alert_id = ANY (@alert_ids::bigint[]) ORDER BY d.id;

-- name: OpenAlertCounts :many
SELECT severity, count(*)::int AS n FROM alerts
WHERE state = 'open' AND alert_in_scope(subject, @all_sites::boolean, @server_ids::bigint[], @check_ids::bigint[], @site_ids::bigint[])
GROUP BY severity;

-- name: SearchPackageNames :many
SELECT DISTINCT p.ecosystem, p.name FROM packages p
JOIN site_packages sp ON sp.package_id = p.id
JOIN sites s ON s.id = sp.site_id AND s.gone_at IS NULL
WHERE p.name ILIKE '%' || @q::text || '%' AND (@all_sites::boolean OR s.id = ANY (@site_ids::bigint[]))
ORDER BY p.name LIMIT 20;

-- name: DeleteServer :execrows
DELETE FROM servers WHERE id = @id;

-- name: FleetLatestMetrics :many
-- Latest CPU, memory and disk usage of every server, for the overview.
SELECT DISTINCT ON (server_id, name, tag) server_id, name, tag, value
FROM metrics
WHERE time > now() - interval '10 minutes' AND name IN ('cpu.usage_pct', 'mem.used_pct', 'disk.used_pct', 'load.1', 'cpu.cores')
ORDER BY server_id, name, tag, time DESC;

-- name: SiteDeploys :many
-- A page of a site's deploys, newest first; @before_id (0 = from the newest)
-- is the last deploy of the previous page.
SELECT d.id, d.detected_at, d.old_hash, d.new_hash FROM deploys d
WHERE d.site_id = @site_id
  AND (@before_id::bigint = 0 OR (d.detected_at, d.id) <
       (SELECT b.detected_at, b.id FROM deploys b WHERE b.id = @before_id AND b.site_id = @site_id))
ORDER BY d.detected_at DESC, d.id DESC
LIMIT @lim;

-- name: DeployChangesFor :many
SELECT dc.deploy_id, dc.change, p.ecosystem, p.name, p.version, dc.direct, dc.dev
FROM deploy_changes dc JOIN packages p ON p.id = dc.package_id
WHERE dc.deploy_id = ANY (@deploy_ids::bigint[])
ORDER BY dc.deploy_id, p.ecosystem, p.name, p.version;

-- name: ScopedSites :many
-- The sites of a limited scope, live or gone, with what their visibility
-- extends to: their servers, and their domains for the checks.
SELECT id, server_id, domains FROM sites WHERE id = ANY (@site_ids::bigint[]);
