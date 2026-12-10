-- SSL certificate expiry reminders an admin sets in the dashboard (Settings →
-- Alert thresholds): the days before expiry at which a certificate's one
-- alert notifies, and from which day on it is critical. No row: the built-in
-- default (internal/server/alerts.DefaultSSLReminders). At most one row.
--
-- Open SSL alerts move to the new stage numbering: a stage was the index of
-- the reminder reached (1–4 for 15, 10, 5 days and 24 hours; 5 expired or
-- invalid), now it is 366 − the reminder's days (366: expired or invalid), so
-- editing the list neither re-sends nor skips a reminder already sent.

-- +goose Up
CREATE TABLE ssl_reminders (
    id            smallint    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    -- Days before expiry, longest first: 20, 15, 7, 5, 2, 1.
    days          smallint[]  NOT NULL CHECK (cardinality(days) BETWEEN 1 AND 20 AND 0 < ALL (days) AND 365 >= ALL (days)),
    -- Within this many days the alert is critical; 0: only once expired or invalid.
    critical_days smallint    NOT NULL CHECK (critical_days BETWEEN 0 AND 365),
    updated_at    timestamptz NOT NULL DEFAULT now()
);

UPDATE alerts SET stage = CASE stage WHEN 1 THEN 351 WHEN 2 THEN 356 WHEN 3 THEN 361 WHEN 4 THEN 365 ELSE 366 END
WHERE rule = 'ssl' AND state = 'open' AND stage BETWEEN 1 AND 5;

-- +goose Down
UPDATE alerts SET stage = CASE WHEN stage >= 366 THEN 5 WHEN stage >= 365 THEN 4 WHEN stage >= 361 THEN 3 WHEN stage >= 356 THEN 2 ELSE 1 END
WHERE rule = 'ssl' AND state = 'open' AND stage > 5;
DROP TABLE ssl_reminders;
