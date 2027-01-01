-- Shared SQLite / Cloudflare D1 schema for CLOUD-IDS alerts.
-- Applied locally in Phase 5 (SQLite) and remotely in Phase 8 (Cloudflare D1).
-- Indexed on created_at, severity, and dedup tuple to keep D1 reads within the
-- free daily cap (5M row reads/day, 100k row writes/day, 500 MB max per DB).

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    source TEXT NOT NULL DEFAULT 'replay',
    predicted_label TEXT NOT NULL,
    confidence REAL NOT NULL,
    severity TEXT NOT NULL,
    shap_json TEXT NOT NULL,
    report_text TEXT,
    repeat_count INTEGER NOT NULL DEFAULT 1,
    last_seen_at TEXT,
    evidence_score INTEGER,
    pipeline_trace_json TEXT,
    analyst_verdict TEXT,
    analyst_note TEXT,
    verdict_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts (created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts (source, predicted_label, severity, last_seen_at);
