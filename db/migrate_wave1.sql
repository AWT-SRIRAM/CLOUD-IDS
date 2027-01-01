-- Wave 1 additive migration for existing CLOUD-IDS SQLite / Cloudflare D1 DBs.
-- Safe and non-destructive: keeps all existing alert rows and report_text intact.

ALTER TABLE alerts ADD COLUMN repeat_count INTEGER NOT NULL DEFAULT 1;
ALTER TABLE alerts ADD COLUMN last_seen_at TEXT;
ALTER TABLE alerts ADD COLUMN evidence_score INTEGER;
ALTER TABLE alerts ADD COLUMN pipeline_trace_json TEXT;
ALTER TABLE alerts ADD COLUMN analyst_verdict TEXT;
ALTER TABLE alerts ADD COLUMN analyst_note TEXT;
ALTER TABLE alerts ADD COLUMN verdict_at TEXT;

CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts (source, predicted_label, severity, last_seen_at);
