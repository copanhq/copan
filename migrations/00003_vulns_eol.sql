-- Vulnerabilities from OSV.dev per package, and end-of-life data from
-- endoflife.date for runtimes, frameworks and operating systems.

-- +goose Up
-- When OSV was last asked about this exact package version.
ALTER TABLE packages ADD COLUMN vulns_checked_at timestamptz;

CREATE TABLE vulns (
    id           text PRIMARY KEY,               -- OSV id: GHSA-…, PYSEC-…, CVE-…
    aliases      text[]      NOT NULL DEFAULT '{}',
    summary      text        NOT NULL DEFAULT '',
    severity     text        NOT NULL DEFAULT 'unknown'
                 CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
    cvss_score   double precision,
    url          text        NOT NULL DEFAULT '',
    published_at timestamptz,
    modified_at  timestamptz,
    withdrawn_at timestamptz,
    fetched_at   timestamptz NOT NULL
);

CREATE TABLE package_vulns (
    package_id    bigint      NOT NULL REFERENCES packages (id) ON DELETE CASCADE,
    vuln_id       text        NOT NULL REFERENCES vulns (id) ON DELETE CASCADE,
    -- Versions of this package that fix it, from the advisory's ranges.
    fixed_in      text[]      NOT NULL DEFAULT '{}',
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (package_id, vuln_id)
);
CREATE INDEX package_vulns_vuln ON package_vulns (vuln_id);

-- Release cycles per product (php 8.2, ubuntu 22.04, laravel 11, …).
CREATE TABLE eol_cycles (
    product      text        NOT NULL,
    cycle        text        NOT NULL,
    release_date date,
    eol_from     date,
    is_eol       boolean     NOT NULL DEFAULT false,
    is_lts       boolean     NOT NULL DEFAULT false,
    latest       text        NOT NULL DEFAULT '',
    fetched_at   timestamptz NOT NULL,
    PRIMARY KEY (product, cycle)
);

-- +goose Down
DROP TABLE eol_cycles;
DROP TABLE package_vulns;
DROP TABLE vulns;
ALTER TABLE packages DROP COLUMN vulns_checked_at;
