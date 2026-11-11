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
