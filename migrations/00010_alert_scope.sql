-- Whether an alert is visible to a reader limited to some sites (package
-- scope). It reads the subject the alert rules write (internal/server/alerts):
-- "server:N…" is about a server, "check:N" about a check, "site:N" about a
-- site. Anything else, such as the fleet-wide "pkg:…" vulnerability alerts
-- whose text lists every affected site, is visible only to the whole fleet.

-- +goose Up
-- +goose StatementBegin
CREATE FUNCTION alert_in_scope(subject text, all_sites boolean, server_ids bigint[], check_ids bigint[], site_ids bigint[])
RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
    SELECT all_sites
        OR coalesce(substring(subject FROM '^server:(\d+)')::bigint = ANY (server_ids), false)
        OR coalesce(substring(subject FROM '^check:(\d+)$')::bigint = ANY (check_ids), false)
        OR coalesce(substring(subject FROM '^site:(\d+)$')::bigint = ANY (site_ids), false)
$$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION alert_in_scope(text, boolean, bigint[], bigint[], bigint[]);
