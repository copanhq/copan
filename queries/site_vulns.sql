-- site_vulns reconciliation (vulns.Reconcile). @server_id 0 = every server.
-- A row should be open while its site is live, the site has the package
-- version, and OSV lists the vulnerability for it without withdrawing it.

-- name: LockSiteVulnsShared :exec
-- Transaction-scoped; see vulns.Reconcile.
SELECT pg_advisory_xact_lock_shared(@key::bigint);

-- name: LockSiteVulnsExclusive :exec
SELECT pg_advisory_xact_lock(@key::bigint);

-- name: CloseSiteVulns :execrows
-- Close open rows that should no longer be open. closed_at never precedes
-- opened_at: inventories carry the agent's clock, syncs the server's.
UPDATE site_vulns sv SET
    closed_at = greatest(@at::timestamptz, sv.opened_at),
    close_reason = CASE
        WHEN s.gone_at IS NOT NULL THEN 'site_gone'
        WHEN EXISTS (SELECT 1 FROM site_packages sp
                     WHERE sp.site_id = sv.site_id AND sp.package_id = sv.package_id) THEN 'withdrawn'
        WHEN EXISTS (SELECT 1 FROM site_packages sp JOIN packages p ON p.id = sp.package_id
                     WHERE sp.site_id = sv.site_id AND p.ecosystem = old.ecosystem AND p.name = old.name) THEN 'upgraded'
        ELSE 'removed'
    END
FROM sites s, packages old
WHERE s.id = sv.site_id AND old.id = sv.package_id
  AND sv.closed_at IS NULL
  AND (@server_id::bigint = 0 OR s.server_id = @server_id::bigint)
  AND NOT (s.gone_at IS NULL
       AND EXISTS (SELECT 1 FROM site_packages sp
                   WHERE sp.site_id = sv.site_id AND sp.package_id = sv.package_id)
       AND EXISTS (SELECT 1 FROM package_vulns pv JOIN vulns v ON v.id = pv.vuln_id AND v.withdrawn_at IS NULL
                   WHERE pv.package_id = sv.package_id AND pv.vuln_id = sv.vuln_id));

-- name: OpenSiteVulns :execrows
-- Open a row for every exposure that has none.
INSERT INTO site_vulns (site_id, vuln_id, package_id, direct, dev, opened_at)
SELECT sp.site_id, pv.vuln_id, sp.package_id, sp.direct, sp.dev, @at::timestamptz
FROM site_packages sp
JOIN sites s ON s.id = sp.site_id AND s.gone_at IS NULL
JOIN package_vulns pv ON pv.package_id = sp.package_id
JOIN vulns v ON v.id = pv.vuln_id AND v.withdrawn_at IS NULL
WHERE (@server_id::bigint = 0 OR s.server_id = @server_id::bigint)
ON CONFLICT (site_id, vuln_id, package_id) WHERE closed_at IS NULL DO NOTHING;

-- name: ListSiteVulnRows :many
-- A site's timeline, for tests and the history API.
SELECT sv.id, sv.vuln_id, p.ecosystem, p.name, p.version, sv.direct, sv.dev,
       sv.opened_at, sv.closed_at, sv.close_reason, sv.backfilled
FROM site_vulns sv JOIN packages p ON p.id = sv.package_id
WHERE sv.site_id = @site_id
ORDER BY sv.opened_at, sv.id;

-- name: SiteVulnHistory :many
-- A site's exposures that are open or ended since @since, latest first.
SELECT sv.id, sv.vuln_id, v.aliases, v.severity, v.summary, v.url,
       p.ecosystem, p.name, p.version, sv.direct, sv.dev,
       sv.opened_at, sv.closed_at, sv.close_reason, sv.backfilled
FROM site_vulns sv
JOIN vulns v ON v.id = sv.vuln_id
JOIN packages p ON p.id = sv.package_id
WHERE sv.site_id = @site_id AND (sv.closed_at IS NULL OR sv.closed_at >= @since::timestamptz)
ORDER BY sv.closed_at DESC NULLS FIRST, sv.opened_at DESC, sv.id DESC;

-- name: FixedVulnStats :one
-- Vulnerabilities fixed on sites since @since: (site, CVE) pairs whose
-- exposure ended by an upgrade or removal and has not come back. One CVE
-- from several databases (GHSA, PYSEC, ...) counts once, as vulns.DisplayID
-- does. Same scope as the overview: direct, non-dev, @severities.
-- Time to fix runs from the first opening to the last close of the pair; a
-- pair with a backfilled row has no known start and is left out of it.
WITH r AS (
    SELECT sv.site_id, sv.opened_at, sv.closed_at, sv.close_reason, sv.backfilled,
           coalesce((SELECT x.a FROM unnest(array_prepend(v.id, v.aliases)) WITH ORDINALITY AS x(a, i)
                     WHERE x.a LIKE 'CVE-%' ORDER BY x.i LIMIT 1), v.id) AS vuln
    FROM site_vulns sv JOIN vulns v ON v.id = sv.vuln_id AND v.withdrawn_at IS NULL
    WHERE v.severity = ANY (@severities::text[]) AND sv.direct AND NOT sv.dev
      AND (@all_sites::boolean OR sv.site_id = ANY (@site_ids::bigint[]))
), pairs AS (
    SELECT min(opened_at) AS first_opened, max(closed_at) AS last_closed,
           bool_or(closed_at IS NULL) AS still_open, bool_or(backfilled) AS backfilled,
           (array_agg(close_reason ORDER BY closed_at DESC))[1] AS last_reason
    FROM r GROUP BY site_id, vuln
)
SELECT count(*)::int AS fixed,
       count(*) FILTER (WHERE NOT backfilled)::int AS timed,
       coalesce(percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM last_closed - first_opened))
                FILTER (WHERE NOT backfilled), 0)::float8 AS median_seconds
FROM pairs
WHERE NOT still_open AND last_reason IN ('upgraded', 'removed') AND last_closed >= @since::timestamptz;
