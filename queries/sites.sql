-- name: LockServerSites :many
-- Current sites of a server, locked for the inventory transaction.
SELECT id, key, lock_hash, seen_at, gone_at FROM sites
WHERE server_id = @server_id
FOR UPDATE;

-- name: UpsertSite :one
INSERT INTO sites (
    server_id, key, domains, patterns, path, stack, runtime,
    framework_version, lock_hash, detail, seen_at, gone_at
) VALUES (
    @server_id, @key, @domains, @patterns, @path, @stack, @runtime,
    @framework_version, @lock_hash, @detail, @seen_at, NULL
)
ON CONFLICT (server_id, key) DO UPDATE SET
    domains = excluded.domains,
    patterns = excluded.patterns,
    path = excluded.path,
    stack = excluded.stack,
    runtime = excluded.runtime,
    framework_version = excluded.framework_version,
    lock_hash = excluded.lock_hash,
    detail = excluded.detail,
    seen_at = excluded.seen_at,
    gone_at = NULL
RETURNING id;

-- name: MarkSitesGone :execrows
-- Sites the newest inventory no longer lists.
UPDATE sites SET gone_at = @at
WHERE server_id = @server_id
  AND gone_at IS NULL
  AND seen_at < @at
  AND NOT (key = ANY (@keep::text[]));

-- name: UpsertPackages :many
-- Bulk upsert; the no-op DO UPDATE makes RETURNING include existing rows.
INSERT INTO packages (purl, ecosystem, name, version)
SELECT unnest(@purls::text[]), unnest(@ecosystems::text[]), unnest(@names::text[]), unnest(@versions::text[])
ON CONFLICT (purl) DO UPDATE SET purl = excluded.purl
RETURNING id, purl;

-- name: DeleteSitePackages :many
-- Returns the removed rows: the previous set, for deploy_changes.
DELETE FROM site_packages WHERE site_id = @site_id
RETURNING package_id, direct, dev;

-- name: InsertSitePackages :exec
INSERT INTO site_packages (site_id, package_id, direct, dev)
SELECT @site_id::bigint, unnest(@package_ids::bigint[]), unnest(@direct::boolean[]), unnest(@dev::boolean[])
ON CONFLICT DO NOTHING;

-- name: InsertDeploy :one
INSERT INTO deploys (site_id, detected_at, old_hash, new_hash)
VALUES (@site_id, @detected_at, @old_hash, @new_hash)
RETURNING id;

-- name: InsertDeployChanges :exec
INSERT INTO deploy_changes (deploy_id, package_id, change, direct, dev)
SELECT @deploy_id::bigint, unnest(@package_ids::bigint[]), unnest(@changes::text[]),
       unnest(@direct::boolean[]), unnest(@dev::boolean[]);

-- name: ListSites :many
SELECT * FROM sites WHERE server_id = @server_id ORDER BY key;

-- name: ListSitePackages :many
SELECT p.purl, p.ecosystem, p.name, p.version, sp.direct, sp.dev
FROM site_packages sp JOIN packages p ON p.id = sp.package_id
WHERE sp.site_id = @site_id
ORDER BY p.purl;

-- name: ListDeploys :many
SELECT * FROM deploys WHERE site_id = @site_id ORDER BY detected_at;

-- name: ListDeployChanges :many
SELECT dc.deploy_id, dc.change, p.purl, p.ecosystem, p.name, p.version, dc.direct, dc.dev
FROM deploy_changes dc JOIN packages p ON p.id = dc.package_id
WHERE dc.deploy_id = @deploy_id
ORDER BY p.ecosystem, p.name, dc.change DESC, p.version;
