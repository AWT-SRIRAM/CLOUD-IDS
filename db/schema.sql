-- Shared SQLite / Cloudflare D1 schema for CLOUD-IDS alerts.
-- Applied locally in Phase 5 (SQLite) and remotely in Phase 8 (Cloudflare D1).
-- Indexed on created_at and severity to keep D1 reads within the free daily cap
-- (5M row reads/day, 100k row writes/day, 500 MB max per DB).

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    source TEXT NOT NULL DEFAULT 'replay',
    predicted_label TEXT NOT NULL,
    confidence REAL NOT NULL,
    severity TEXT NOT NULL,
    shap_json TEXT NOT NULL,
    report_text TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts (created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity);
