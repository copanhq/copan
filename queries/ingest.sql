-- name: RecordEnvelope :execrows
-- 1 = new envelope, 0 = already ingested (a retry): skip its payload.
INSERT INTO ingested_envelopes (server_id, envelope_id)
VALUES (@server_id, @envelope_id)
ON CONFLICT DO NOTHING;

-- name: InsertMetrics :copyfrom
INSERT INTO metrics (time, server_id, name, tag, value)
VALUES (@time, @server_id, @name, @tag, @value);

-- name: PruneEnvelopes :execrows
DELETE FROM ingested_envelopes WHERE received_at < @before;
