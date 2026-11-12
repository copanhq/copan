-- Latest released versions from the package registries (Packagist, npm,
-- PyPI), one row per package name across the fleet. The outdated-packages
-- views compare site_packages against it.

-- +goose Up
CREATE TABLE package_latest (
    ecosystem  text        NOT NULL,
    name       text        NOT NULL,
    -- Newest stable release; '' when the registry doesn't know the package.
    latest     text        NOT NULL DEFAULT '',
    -- Newest stable release per major: {"10": "10.48.29", "11": "11.46.1"};
    -- 0.x versions by minor ("0.24"), where a minor is a major.
    by_major   jsonb       NOT NULL DEFAULT '{}',
    -- Why there's no answer: "not in the registry" (a private package).
    error      text        NOT NULL DEFAULT '',
    checked_at timestamptz NOT NULL,
    PRIMARY KEY (ecosystem, name)
);

-- +goose Down
DROP TABLE package_latest;
