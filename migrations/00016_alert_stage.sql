-- Escalating alerts: a rule can grade one problem in stages (SSL expiry at
-- 15, 10, 5 days and 24 hours), so one open alert per (rule, subject) notifies
-- again each time its stage goes up, and only then.
--
-- alerts.stage only rises while the alert is open; a new alert starts over.
-- An 'escalated' delivery is created once per stage step: the engine bumps
-- the stage with a conditional UPDATE (stage < new) and only the evaluation
-- that wins creates the deliveries, so deliveries need no stage of their own.

-- +goose Up
ALTER TABLE alerts ADD COLUMN stage smallint NOT NULL DEFAULT 0;

ALTER TABLE alert_deliveries DROP CONSTRAINT alert_deliveries_event_check;
ALTER TABLE alert_deliveries ADD CONSTRAINT alert_deliveries_event_check
    CHECK (event IN ('opened', 'escalated', 'resolved'));
-- One 'opened' and one 'resolved' per (alert, channel); 'escalated' repeats.
ALTER TABLE alert_deliveries DROP CONSTRAINT alert_deliveries_alert_id_channel_id_event_key;
CREATE UNIQUE INDEX alert_deliveries_once ON alert_deliveries (alert_id, channel_id, event)
    WHERE event <> 'escalated';

-- +goose Down
DELETE FROM alert_deliveries WHERE event = 'escalated';
DROP INDEX alert_deliveries_once;
ALTER TABLE alert_deliveries ADD CONSTRAINT alert_deliveries_alert_id_channel_id_event_key
    UNIQUE (alert_id, channel_id, event);
ALTER TABLE alert_deliveries DROP CONSTRAINT alert_deliveries_event_check;
ALTER TABLE alert_deliveries ADD CONSTRAINT alert_deliveries_event_check
    CHECK (event IN ('opened', 'resolved'));
ALTER TABLE alerts DROP COLUMN stage;
