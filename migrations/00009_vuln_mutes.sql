-- Muted vulnerabilities: left out of the vulnerability lists, counts and
-- alerts until the mute expires or is ended. The justifications are VEX's
-- (OpenVEX / CycloneDX "not_affected" reasons) plus risk_accepted, so a VEX
-- export later is a query over this table.

-- +goose Up
CREATE TABLE vuln_mutes (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- The vulnerability as the fleet view groups it (vulns.CanonicalID): the
    -- CVE when an advisory has one, else the OSV id. Not a foreign key: one
    -- CVE is several vulns rows (GHSA, PYSEC, ...) and the mute covers all.
    vuln_id       text        NOT NULL,
    site_id       bigint      REFERENCES sites (id) ON DELETE CASCADE,   -- NULL = whole fleet
    justification text        NOT NULL CHECK (justification IN (
        'component_not_present', 'vulnerable_code_not_present',
        'vulnerable_code_not_in_execute_path',
        'vulnerable_code_cannot_be_controlled_by_adversary',
        'inline_mitigations_already_exist', 'risk_accepted')),
    note          text        NOT NULL CHECK (note <> ''),
    created_by    bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    -- NULL: until ended. Ending a mute sets it to the time it ended, so the
    -- record stays.
    expires_at    timestamptz
);
CREATE INDEX vuln_mutes_vuln ON vuln_mutes (vuln_id);

-- +goose Down
DROP TABLE vuln_mutes;
