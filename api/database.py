"""Local SQLite persistence layer reusing the shared db/schema.sql schema.

Uses short-lived, context-managed SQLite connections per operation so calls
remain thread-safe under FastAPI worker threads.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCHEMA_SQL_PATH = REPO_ROOT / "db" / "schema.sql"
DEFAULT_DB_PATH = REPO_ROOT / "db" / "alerts.db"


def _connect(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(
    db_path: str | Path = DEFAULT_DB_PATH,
    schema_sql_path: str | Path = DEFAULT_SCHEMA_SQL_PATH,
) -> Path:
    """Create the SQLite database and apply db/schema.sql (idempotent)."""
    sql = Path(schema_sql_path).read_text(encoding="utf-8")
    target = Path(db_path)
    with closing(_connect(target)) as conn:
        with conn:
            conn.executescript(sql)
    return target


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    raw_shap = item.get("shap_json") or "[]"
    try:
        item["shap"] = json.loads(raw_shap)
    except (TypeError, ValueError):
        item["shap"] = []
    return item


def insert_alert(
    *,
    predicted_label: str,
    confidence: float,
    severity: str,
    shap_reasons: list[dict[str, Any]],
    source: str = "api",
    report_text: str | None = None,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    """Insert a flagged alert row and return the stored record."""
    shap_json = json.dumps(shap_reasons)
    with closing(_connect(db_path)) as conn:
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO alerts (source, predicted_label, confidence, severity, shap_json, report_text)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (source, predicted_label, float(confidence), severity, shap_json, report_text),
            )
            alert_id = cursor.lastrowid
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if row is None:
        raise RuntimeError(f"Inserted alert id={alert_id} could not be reloaded.")
    return _row_to_dict(row)


def list_alerts(
    *,
    limit: int = 50,
    offset: int = 0,
    severity: str | None = None,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> list[dict[str, Any]]:
    """Query alerts ordered by most recent first (uses created_at/severity indexes)."""
    safe_limit = max(1, min(int(limit), 500))
    safe_offset = max(0, int(offset))
    with closing(_connect(db_path)) as conn:
        if severity:
            rows = conn.execute(
                """
                SELECT * FROM alerts
                WHERE severity = ?
                ORDER BY created_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (severity.upper(), safe_limit, safe_offset),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT * FROM alerts
                ORDER BY created_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (safe_limit, safe_offset),
            ).fetchall()
    return [_row_to_dict(r) for r in rows]


def get_alert_by_id(
    alert_id: int,
    *,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> dict[str, Any] | None:
    """Fetch a single alert by primary key, or None if not found."""
    with closing(_connect(db_path)) as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (int(alert_id),)).fetchone()
    return _row_to_dict(row) if row is not None else None


def update_alert_report(
    alert_id: int,
    report_text: str,
    *,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> bool:
    """Persist an Ollama incident report summary onto an existing alert (Phase 7)."""
    with closing(_connect(db_path)) as conn:
        with conn:
            cursor = conn.execute(
                "UPDATE alerts SET report_text = ? WHERE id = ?",
                (report_text, int(alert_id)),
            )
    return cursor.rowcount > 0


def get_alert_stats(*, db_path: str | Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Return aggregate alert counts grouped by severity and predicted_label."""
    with closing(_connect(db_path)) as conn:
        total = int(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
        by_severity = {
            row["severity"]: int(row["cnt"])
            for row in conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity ORDER BY cnt DESC"
            ).fetchall()
        }
        by_label = {
            row["predicted_label"]: int(row["cnt"])
            for row in conn.execute(
                """
                SELECT predicted_label, COUNT(*) AS cnt
                FROM alerts
                GROUP BY predicted_label
                ORDER BY cnt DESC
                """
            ).fetchall()
        }
    return {
        "total_alerts": total,
        "by_severity": by_severity,
        "by_label": by_label,
    }
