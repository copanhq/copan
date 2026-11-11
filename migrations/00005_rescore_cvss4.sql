-- CVSS v4 scoring: advisories stored without a score are fetched again, so
-- those that carry only a v4 vector get a score (and, if they have no
-- database rating, a severity). Their packages are due at the next hourly sync.

-- +goose Up
UPDATE vulns SET modified_at = NULL WHERE cvss_score IS NULL;
UPDATE packages SET vulns_checked_at = NULL
WHERE id IN (SELECT pv.package_id FROM package_vulns pv JOIN vulns v ON v.id = pv.vuln_id WHERE v.cvss_score IS NULL);

-- +goose Down
-- Nothing to undo: the next sync stores the same data either way.
SELECT 1;
