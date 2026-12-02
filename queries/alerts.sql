-- name: ListOpenAlerts :many
SELECT * FROM alerts WHERE state = 'open' ORDER BY opened_at;

-- name: ListOpenAlertsForRule :many
SELECT * FROM alerts WHERE state = 'open' AND rule = @rule;

-- name: OpenAlert :one
-- Returns no row if the alert is already open (dedup by the partial index).
INSERT INTO alerts (rule, subject, severity, stage, title, detail, server_id, opened_at, last_seen_at)
VALUES (@rule, @subject, @severity, @stage, @title, @detail, @server_id, @at, @at)
ON CONFLICT (rule, subject) WHERE state = 'open' DO NOTHING
RETURNING *;

-- name: TouchAlert :exec
-- Still firing: refresh what's shown; severity can escalate (warn -> critical).
-- The stage is left alone: only EscalateAlert raises it.
UPDATE alerts SET last_seen_at = @at, title = @title, detail = @detail, severity = @severity
WHERE id = @id;

-- name: EscalateAlert :one
-- Still firing at a higher stage. Returns no row if the alert is no longer
-- open or another evaluation already raised it this far: only the caller
-- that gets the row notifies.
UPDATE alerts SET last_seen_at = @at, title = @title, detail = @detail, severity = @severity, stage = @stage
WHERE id = @id AND state = 'open' AND stage < @stage
RETURNING *;

-- name: ResolveAlert :one
UPDATE alerts SET state = 'resolved', resolved_at = @at
WHERE id = @id AND state = 'open'
RETURNING *;

-- name: GetAlert :one
SELECT * FROM alerts WHERE id = @id;

-- name: ListRecentAlerts :many
SELECT * FROM alerts ORDER BY opened_at DESC LIMIT @lim;

-- name: CreateDelivery :one
INSERT INTO alert_deliveries (alert_id, channel_id, event)
VALUES (@alert_id, @channel_id, @event)
ON CONFLICT (alert_id, channel_id, event) WHERE event <> 'escalated' DO NOTHING
RETURNING id;

-- name: GetDelivery :one
SELECT * FROM alert_deliveries WHERE id = @id;

-- name: MarkDelivery :exec
UPDATE alert_deliveries
SET status = @status, attempts = attempts + 1, error = @error, sent_at = @sent_at
WHERE id = @id;

-- name: ListDeliveries :many
SELECT * FROM alert_deliveries WHERE alert_id = @alert_id ORDER BY id;

-- name: CreateChannel :one
INSERT INTO alert_channels (name, type, config, min_severity)
VALUES (@name, @type, @config, @min_severity)
RETURNING *;

-- name: ListChannels :many
SELECT * FROM alert_channels ORDER BY name;

-- name: ListEnabledChannels :many
SELECT * FROM alert_channels WHERE enabled ORDER BY id;

-- name: GetChannel :one
SELECT * FROM alert_channels WHERE id = @id;

-- name: GetChannelByName :one
SELECT * FROM alert_channels WHERE name = @name;

-- name: SetChannelEnabled :execrows
UPDATE alert_channels SET enabled = @enabled WHERE name = @name;

-- name: DeleteChannel :execrows
DELETE FROM alert_channels WHERE name = @name;

-- name: UpdateChannel :one
UPDATE alert_channels SET name = @name, min_severity = @min_severity WHERE id = @id
RETURNING *;

-- name: SetChannelConfig :exec
UPDATE alert_channels SET config = @config WHERE id = @id;
