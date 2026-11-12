-- name: PackageNamesToCheck :many
-- Direct dependencies of live sites whose latest version wasn't looked up
-- since @before, never-looked-up first. Transitive dependencies aren't
-- looked up: thousands of names, and nobody upgrades them directly.
SELECT p.ecosystem, p.name
FROM packages p
JOIN site_packages sp ON sp.package_id = p.id AND sp.direct
JOIN sites s ON s.id = sp.site_id AND s.gone_at IS NULL
LEFT JOIN package_latest l ON l.ecosystem = p.ecosystem AND l.name = p.name
WHERE l.checked_at IS NULL OR l.checked_at < @before
GROUP BY p.ecosystem, p.name, l.checked_at
ORDER BY l.checked_at NULLS FIRST, p.ecosystem, p.name
LIMIT @lim;

-- name: UpsertPackageLatest :exec
INSERT INTO package_latest (ecosystem, name, latest, by_major, error, checked_at)
VALUES (@ecosystem, @name, @latest, @by_major, @error, @checked_at)
ON CONFLICT (ecosystem, name) DO UPDATE SET
    latest = excluded.latest, by_major = excluded.by_major,
    error = excluded.error, checked_at = excluded.checked_at;

-- name: PackageLatestFor :many
SELECT * FROM package_latest
WHERE (ecosystem, name) IN (SELECT unnest(@ecosystems::text[]), unnest(@names::text[]));

-- name: FleetDirectPackages :many
-- Direct dependencies of the live sites in scope, with their latest
-- versions where known: the fleet's outdated packages are computed from it.
SELECT p.ecosystem, p.name, p.version, sp.dev,
       s.id AS site_id, s.domains, s.path, srv.name AS server_name,
       l.latest, l.by_major
FROM site_packages sp
JOIN packages p ON p.id = sp.package_id
JOIN sites s ON s.id = sp.site_id AND s.gone_at IS NULL
JOIN servers srv ON srv.id = s.server_id
JOIN package_latest l ON l.ecosystem = p.ecosystem AND l.name = p.name AND l.latest <> ''
WHERE sp.direct
  AND (@include_dev::boolean OR NOT sp.dev)
  AND (@all_sites::boolean OR s.id = ANY (@site_ids::bigint[]))
ORDER BY p.ecosystem, p.name, s.id;
