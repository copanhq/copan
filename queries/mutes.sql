-- name: ActiveMutes :many
SELECT id, vuln_id, site_id, justification, expires_at FROM vuln_mutes
WHERE expires_at IS NULL OR expires_at > now();

-- name: ListMutes :many
-- Newest first; ended and expired ones too with @include_ended.
SELECT m.id, m.vuln_id, m.site_id, m.justification, m.note, m.created_at, m.expires_at,
       (m.expires_at IS NULL OR m.expires_at > now())::boolean AS active,
       coalesce(s.domains, '{}')::text[] AS site_domains, coalesce(s.path, '')::text AS site_path,
       coalesce(u.email, '')::text AS created_by_email
FROM vuln_mutes m
LEFT JOIN sites s ON s.id = m.site_id
LEFT JOIN users u ON u.id = m.created_by
WHERE @include_ended::boolean OR m.expires_at IS NULL OR m.expires_at > now()
ORDER BY m.created_at DESC, m.id DESC;

-- name: VulnsMatching :many
-- Stored advisories with this id or alias.
SELECT id, aliases FROM vulns WHERE id = @id::text OR @id::text = ANY (aliases) ORDER BY id;

-- name: ActiveMuteExists :one
SELECT EXISTS (
    SELECT 1 FROM vuln_mutes
    WHERE vuln_id = @vuln_id AND site_id IS NOT DISTINCT FROM sqlc.narg('site_id')::bigint
      AND (expires_at IS NULL OR expires_at > now())
)::boolean;

-- name: InsertMute :one
INSERT INTO vuln_mutes (vuln_id, site_id, justification, note, created_by, expires_at)
VALUES (@vuln_id, sqlc.narg('site_id'), @justification, @note, sqlc.narg('created_by'), sqlc.narg('expires_at'))
RETURNING id;

-- name: EndMute :execrows
UPDATE vuln_mutes SET expires_at = now()
WHERE id = @id AND (expires_at IS NULL OR expires_at > now());
