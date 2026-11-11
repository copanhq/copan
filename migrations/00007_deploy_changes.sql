-- What each deploy changed in a site's packages. Ingest replaces
-- site_packages wholesale, so this is the only record of the previous set.
-- A version bump is a 'removed' and an 'added' row with the same
-- (ecosystem, name); readers pair them. A package whose only change is its
-- direct/dev flags is not recorded.

-- +goose Up
CREATE TABLE deploy_changes (
    deploy_id  bigint  NOT NULL REFERENCES deploys (id) ON DELETE CASCADE,
    package_id bigint  NOT NULL REFERENCES packages (id),
    change     text    NOT NULL CHECK (change IN ('added', 'removed')),
    -- Flags on the site: before the deploy for 'removed', after it for 'added'.
    direct     boolean NOT NULL,
    dev        boolean NOT NULL,
    PRIMARY KEY (deploy_id, package_id, change)
);
CREATE INDEX deploy_changes_package ON deploy_changes (package_id);

-- +goose Down
DROP TABLE deploy_changes;
