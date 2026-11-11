-- When each site became exposed to a vulnerability and when that ended.
-- package_vulns is current state only; this is the history reports read
-- ("CVEs fixed this month", time-to-fix). vulns.Reconcile keeps it in step
-- with site_packages and package_vulns.
--
-- A row is one (site, vuln, package version). An upgrade to a version that
-- is still affected closes one row as 'upgraded' and opens another, so a
-- vulnerability is fixed on a site only when no row for that (site, vuln)
-- is open.

-- +goose Up
CREATE TABLE site_vulns (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    site_id      bigint      NOT NULL REFERENCES sites (id) ON DELETE CASCADE,
    vuln_id      text        NOT NULL REFERENCES vulns (id) ON DELETE CASCADE,
    package_id   bigint      NOT NULL REFERENCES packages (id),
    -- Flags on the site when the row was opened.
    direct       boolean     NOT NULL,
    dev          boolean     NOT NULL,
    opened_at    timestamptz NOT NULL,
    closed_at    timestamptz,
    -- upgraded: the site still has the package, at another version;
    -- removed: it no longer has the package; withdrawn: the advisory no
    -- longer covers this version; site_gone: the site left the inventory.
    close_reason text CHECK (close_reason IN ('upgraded', 'removed', 'withdrawn', 'site_gone')),
    -- Opened by this migration: already exposed at some unknown earlier
    -- time, so opened_at is not when it started. Leave out of time-to-fix.
    backfilled   boolean     NOT NULL DEFAULT false,
    CHECK ((closed_at IS NULL) = (close_reason IS NULL))
);
CREATE UNIQUE INDEX site_vulns_open ON site_vulns (site_id, vuln_id, package_id) WHERE closed_at IS NULL;
CREATE INDEX site_vulns_closed ON site_vulns (closed_at) WHERE closed_at IS NOT NULL;
CREATE INDEX site_vulns_vuln ON site_vulns (vuln_id);

INSERT INTO site_vulns (site_id, vuln_id, package_id, direct, dev, opened_at, backfilled)
SELECT sp.site_id, pv.vuln_id, sp.package_id, sp.direct, sp.dev, now(), true
FROM site_packages sp
JOIN sites s ON s.id = sp.site_id AND s.gone_at IS NULL
JOIN package_vulns pv ON pv.package_id = sp.package_id
JOIN vulns v ON v.id = pv.vuln_id AND v.withdrawn_at IS NULL;

-- +goose Down
DROP TABLE site_vulns;
