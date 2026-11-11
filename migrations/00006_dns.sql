-- DNS checks (dns: a hostname's records; dns_zone: a registrable domain's
-- delegation, MX, SPF, DMARC, CAA) and the approved record sets they are
-- compared with. A difference is an alert until an admin accepts it or DNS
-- goes back.

-- +goose Up
ALTER TABLE checks DROP CONSTRAINT checks_type_check;
ALTER TABLE checks ADD CONSTRAINT checks_type_check
    CHECK (type IN ('uptime', 'ssl', 'domain', 'dns', 'dns_zone'));

CREATE TABLE dns_baselines (
    check_id         bigint      PRIMARY KEY REFERENCES checks (id) ON DELETE CASCADE,
    -- {"NS": ["ns1.example.net", …], "A": […]}: sorted values, empty sets left out.
    records          jsonb       NOT NULL,
    approved_at      timestamptz NOT NULL,
    -- Email of the admin who accepted it; '' for the first snapshot.
    approved_by      text        NOT NULL DEFAULT '',
    -- Don't compare A/AAAA: for load balancers and CDNs that rotate addresses.
    ignore_addresses boolean     NOT NULL DEFAULT false
);

-- +goose Down
DROP TABLE dns_baselines;
DELETE FROM checks WHERE type IN ('dns', 'dns_zone');
ALTER TABLE checks DROP CONSTRAINT checks_type_check;
ALTER TABLE checks ADD CONSTRAINT checks_type_check CHECK (type IN ('uptime', 'ssl', 'domain'));
