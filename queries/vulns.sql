-- name: PackagesToCheck :many
-- Package versions in use on a live site that OSV hasn't been asked about
-- since @before, never-checked first.
SELECT p.id, p.purl, p.ecosystem, p.name, p.version FROM packages p
WHERE (p.vulns_checked_at IS NULL OR p.vulns_checked_at < @before)
  AND EXISTS (SELECT 1 FROM site_packages sp JOIN sites s ON s.id = sp.site_id
              WHERE sp.package_id = p.id AND s.gone_at IS NULL)
ORDER BY p.vulns_checked_at NULLS FIRST, p.id
LIMIT @lim;

-- name: MarkPackagesChecked :exec
UPDATE packages SET vulns_checked_at = @at WHERE id = ANY (@ids::bigint[]);

-- name: VulnsModified :many
SELECT id, modified_at FROM vulns WHERE id = ANY (@ids::text[]);

-- name: UpsertVuln :exec
INSERT INTO vulns (id, aliases, summary, severity, cvss_score, url, published_at, modified_at, withdrawn_at, fetched_at)
VALUES (@id, @aliases, @summary, @severity, @cvss_score, @url, @published_at, @modified_at, @withdrawn_at, @fetched_at)
ON CONFLICT (id) DO UPDATE SET
    aliases = excluded.aliases, summary = excluded.summary, severity = excluded.severity,
    cvss_score = excluded.cvss_score, url = excluded.url, published_at = excluded.published_at,
    modified_at = excluded.modified_at, withdrawn_at = excluded.withdrawn_at, fetched_at = excluded.fetched_at;

-- name: DeletePackageVulnsExcept :exec
-- Advisories OSV no longer reports for this version (withdrawn, corrected ranges).
DELETE FROM package_vulns WHERE package_id = @package_id AND NOT (vuln_id = ANY (@keep::text[]));

-- name: UpsertPackageVuln :exec
INSERT INTO package_vulns (package_id, vuln_id, fixed_in)
VALUES (@package_id, @vuln_id, @fixed_in)
ON CONFLICT (package_id, vuln_id) DO UPDATE SET fixed_in = excluded.fixed_in;

-- name: FleetVulns :many
-- Every (vulnerability, affected site) pair on live sites, worst first.
SELECT v.id AS vuln_id, v.aliases, v.summary, v.severity, v.cvss_score, v.url,
       p.ecosystem, p.name AS package, p.version, pv.fixed_in, pv.first_seen_at,
       sp.direct, sp.dev,
       s.id AS site_id, s.domains, s.path, srv.id AS server_id, srv.name AS server_name
FROM package_vulns pv
JOIN vulns v ON v.id = pv.vuln_id AND v.withdrawn_at IS NULL
JOIN packages p ON p.id = pv.package_id
JOIN site_packages sp ON sp.package_id = p.id
JOIN sites s ON s.id = sp.site_id AND s.gone_at IS NULL
JOIN servers srv ON srv.id = s.server_id
WHERE v.severity = ANY (@severities::text[])
  AND (NOT @direct_only::boolean OR sp.direct)
  AND (@include_dev::boolean OR NOT sp.dev)
  AND (@all_sites::boolean OR s.id = ANY (@site_ids::bigint[]))
ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
         v.cvss_score DESC NULLS LAST, v.id, srv.name, s.id;

-- name: PackageUsage :many
-- "Where is package X": every live site using a package by that name.
SELECT p.ecosystem, p.name, p.version, sp.direct, sp.dev,
       s.id AS site_id, s.domains, s.path, srv.name AS server_name,
       (SELECT count(*) FROM package_vulns pv JOIN vulns v ON v.id = pv.vuln_id AND v.withdrawn_at IS NULL
        WHERE pv.package_id = p.id)::int AS vulns
FROM packages p
JOIN site_packages sp ON sp.package_id = p.id
JOIN sites s ON s.id = sp.site_id AND s.gone_at IS NULL
JOIN servers srv ON srv.id = s.server_id
WHERE p.name = @name AND (@ecosystem::text = '' OR p.ecosystem = @ecosystem::text)
  AND (@all_sites::boolean OR s.id = ANY (@site_ids::bigint[]))
ORDER BY p.version, srv.name, s.id;

-- name: UpsertEOLCycles :exec
INSERT INTO eol_cycles (product, cycle, release_date, eol_from, is_eol, is_lts, latest, fetched_at)
SELECT unnest(@products::text[]), unnest(@cycles::text[]), unnest(@release_dates::date[]),
       unnest(@eol_froms::date[]), unnest(@is_eols::boolean[]), unnest(@is_ltss::boolean[]),
       unnest(@latests::text[]), @fetched_at::timestamptz
ON CONFLICT (product, cycle) DO UPDATE SET
    release_date = excluded.release_date, eol_from = excluded.eol_from, is_eol = excluded.is_eol,
    is_lts = excluded.is_lts, latest = excluded.latest, fetched_at = excluded.fetched_at;

-- name: ListEOLCycles :many
SELECT * FROM eol_cycles ORDER BY product, cycle;

-- name: ListLiveSitesForEOL :many
SELECT s.id, s.domains, s.path, s.stack, s.runtime, s.framework_version,
       srv.id AS server_id, srv.name AS server_name
FROM sites s JOIN servers srv ON srv.id = s.server_id
WHERE s.gone_at IS NULL AND (@all_sites::boolean OR s.id = ANY (@site_ids::bigint[]))
ORDER BY srv.name, s.id;

-- name: ListServersOS :many
-- OS and OpenSSL from the latest host snapshot (protojson field names).
-- OpenSSL versions only when the library is OpenSSL itself.
SELECT id, name,
       coalesce(host->'os'->>'id', '')::text AS os_id,
       coalesce(host->'os'->>'versionId', '')::text AS os_version,
       coalesce(host->'os'->>'prettyName', '')::text AS os_name,
       (CASE WHEN host->'openssl'->>'name' = 'openssl' THEN coalesce(host->'openssl'->>'version', '') ELSE '' END)::text AS openssl_version,
       coalesce(host->'openssl'->>'package', '')::text AS openssl_package,
       (CASE WHEN host->'nginx'->'tls'->>'name' = 'openssl' THEN coalesce(host->'nginx'->'tls'->>'version', '') ELSE '' END)::text AS nginx_openssl_version,
       coalesce(host->'nginx'->'tls'->>'package', '')::text AS nginx_openssl_package
FROM servers WHERE host IS NOT NULL
  AND (@all_sites::boolean OR EXISTS (SELECT 1 FROM sites x WHERE x.server_id = servers.id AND x.id = ANY (@site_ids::bigint[])))
ORDER BY name;

-- name: ListPackageVulnPairs :many
SELECT package_id, vuln_id FROM package_vulns WHERE package_id = ANY (@package_ids::bigint[]);
