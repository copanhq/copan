-- name: ListAlertThresholds :many
SELECT t.*, s.name AS server_name
FROM alert_thresholds t LEFT JOIN servers s ON s.id = t.server_id
ORDER BY t.metric, s.name NULLS FIRST;

-- name: AlertThresholdsForMetric :many
SELECT * FROM alert_thresholds WHERE metric = @metric;

-- name: SetAlertThreshold :one
INSERT INTO alert_thresholds (server_id, metric, warn, critical, window_seconds)
VALUES (@server_id, @metric, @warn, @critical, @window_seconds)
ON CONFLICT (server_id, metric) DO UPDATE
SET warn = excluded.warn, critical = excluded.critical, window_seconds = excluded.window_seconds, updated_at = now()
RETURNING *;

-- name: DeleteAlertThreshold :execrows
DELETE FROM alert_thresholds WHERE id = @id;

-- name: GetSSLReminders :one
SELECT * FROM ssl_reminders WHERE id = 1;

-- name: SetSSLReminders :one
INSERT INTO ssl_reminders (id, days, critical_days)
VALUES (1, @days::smallint[], @critical_days)
ON CONFLICT (id) DO UPDATE SET days = excluded.days, critical_days = excluded.critical_days, updated_at = now()
RETURNING *;

-- name: DeleteSSLReminders :execrows
DELETE FROM ssl_reminders WHERE id = 1;
