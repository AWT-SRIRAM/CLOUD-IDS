"""Local SQLite persistence layer reusing the shared db/schema.sql schema.

Uses short-lived, context-managed SQLite connections per operation so calls
remain thread-safe under FastAPI worker threads. Includes additive Wave 1
migrations, 5-minute burst deduplication, pipeline traces, and analyst verdicts.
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
DEFAULT_DEDUP_WINDOW_SECONDS = 300
ALLOWED_VERDICTS: frozenset[str] = frozenset({"confirmed_tp", "false_positive", "needs_review"})

_WAVE1_COLUMNS: tuple[tuple[str, str], ...] = (
    ("repeat_count", "INTEGER NOT NULL DEFAULT 1"),
    ("last_seen_at", "TEXT"),
    ("evidence_score", "INTEGER"),
    ("pipeline_trace_json", "TEXT"),
    ("analyst_verdict", "TEXT"),
    ("analyst_note", "TEXT"),
    ("verdict_at", "TEXT"),
)


def _connect(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_wave1_columns(conn: sqlite3.Connection) -> None:
    tables = {
        row["name"]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    if "alerts" not in tables:
        return
    existing = {row["name"] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()}
    for col_name, col_def in _WAVE1_COLUMNS:
        if col_name not in existing:
            conn.execute(f"ALTER TABLE alerts ADD COLUMN {col_name} {col_def}")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_alerts_dedup "
        "ON alerts (source, predicted_label, severity, last_seen_at)"
    )


def init_db(
    db_path: str | Path = DEFAULT_DB_PATH,
    schema_sql_path: str | Path = DEFAULT_SCHEMA_SQL_PATH,
) -> Path:
    """Create the SQLite database and apply db/schema.sql + additive migrations."""
    sql = Path(schema_sql_path).read_text(encoding="utf-8")
    target = Path(db_path)
    with closing(_connect(target)) as conn:
        with conn:
            # Add Wave 1 columns before executescript creates idx_alerts_dedup on legacy DBs.
            _ensure_wave1_columns(conn)
            conn.executescript(sql)
            _ensure_wave1_columns(conn)
    return target


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    raw_shap = item.get("shap_json") or "[]"
    try:
        item["shap"] = json.loads(raw_shap)
    except (TypeError, ValueError):
        item["shap"] = []
    raw_trace = item.get("pipeline_trace_json")
    try:
        parsed_trace = json.loads(raw_trace) if raw_trace else []
        item["pipeline_trace"] = parsed_trace if isinstance(parsed_trace, list) else []
    except (TypeError, ValueError):
        item["pipeline_trace"] = []
    item["repeat_count"] = int(item.get("repeat_count") or 1)
    return item


def insert_alert(
    *,
    predicted_label: str,
    confidence: float,
    severity: str,
    shap_reasons: list[dict[str, Any]],
    source: str = "api",
    report_text: str | None = None,
    evidence_score: int | None = None,
    pipeline_trace: list[dict[str, Any]] | None = None,
    dedup_window_seconds: int = DEFAULT_DEDUP_WINDOW_SECONDS,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    """Insert a flagged alert row, or fold into an active burst within the window."""
    shap_json = json.dumps(shap_reasons)
    trace_json = json.dumps(pipeline_trace) if pipeline_trace is not None else None
    deduplicated = False

    with closing(_connect(db_path)) as conn:
        with conn:
            existing = None
            if dedup_window_seconds > 0:
                modifier = f"-{int(dedup_window_seconds)} seconds"
                existing = conn.execute(
                    """
                    SELECT id FROM alerts
                    WHERE source = ? AND predicted_label = ? AND severity = ?
                      AND COALESCE(last_seen_at, created_at) >= datetime('now', ?)
                    ORDER BY COALESCE(last_seen_at, created_at) DESC, id DESC
                    LIMIT 1
                    """,
                    (source, predicted_label, severity, modifier),
                ).fetchone()

            if existing is not None:
                alert_id = int(existing["id"])
                deduplicated = True
                conn.execute(
                    """
                    UPDATE alerts
                    SET repeat_count = repeat_count + 1,
                        last_seen_at = datetime('now'),
                        confidence = MAX(confidence, ?),
                        report_text = COALESCE(report_text, ?),
                        evidence_score = COALESCE(?, evidence_score),
                        pipeline_trace_json = COALESCE(?, pipeline_trace_json)
                    WHERE id = ?
                    """,
                    (float(confidence), report_text, evidence_score, trace_json, alert_id),
                )
            else:
                cursor = conn.execute(
                    """
                    INSERT INTO alerts (
                        source, predicted_label, confidence, severity, shap_json, report_text,
                        repeat_count, last_seen_at, evidence_score, pipeline_trace_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, 1, datetime('now'), ?, ?)
                    """,
                    (
                        source,
                        predicted_label,
                        float(confidence),
                        severity,
                        shap_json,
                        report_text,
                        evidence_score,
                        trace_json,
                    ),
                )
                alert_id = int(cursor.lastrowid)
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if row is None:
        raise RuntimeError(f"Inserted/folded alert id={alert_id} could not be reloaded.")
    result = _row_to_dict(row)
    result["deduplicated"] = deduplicated
    return result


def list_alerts(
    *,
    limit: int = 50,
    offset: int = 0,
    severity: str | None = None,
    has_report: bool = False,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> list[dict[str, Any]]:
    """Query alerts ordered by most recently seen first."""
    safe_limit = max(1, min(int(limit), 500))
    safe_offset = max(0, int(offset))
    conditions: list[str] = []
    params: list[Any] = []
    if severity:
        conditions.append("severity = ?")
        params.append(severity.upper())
    if has_report:
        conditions.append("report_text IS NOT NULL AND TRIM(report_text) != ''")
    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    sql = (
        f"SELECT * FROM alerts {where_clause} "
        "ORDER BY COALESCE(last_seen_at, created_at) DESC, id DESC "
        "LIMIT ? OFFSET ?"
    )
    params.extend([safe_limit, safe_offset])
    with closing(_connect(db_path)) as conn:
        rows = conn.execute(sql, params).fetchall()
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


def update_alert_verdict(
    alert_id: int,
    verdict: str,
    note: str | None = None,
    *,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> dict[str, Any] | None:
    """Persist a human analyst verdict and optional note onto an existing alert."""
    clean_verdict = (verdict or "").strip().lower()
    if clean_verdict not in ALLOWED_VERDICTS:
        raise ValueError(f"Invalid verdict '{verdict}'. Must be one of {sorted(ALLOWED_VERDICTS)}.")
    clean_note = (note or "").strip()[:500] or None

    with closing(_connect(db_path)) as conn:
        with conn:
            cursor = conn.execute(
                """
                UPDATE alerts
                SET analyst_verdict = ?, analyst_note = ?, verdict_at = datetime('now')
                WHERE id = ?
                """,
                (clean_verdict, clean_note, int(alert_id)),
            )
            if cursor.rowcount == 0:
                return None
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (int(alert_id),)).fetchone()
    return _row_to_dict(row) if row is not None else None


def get_alert_stats(*, db_path: str | Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Return aggregate alert counts, live measured FPR, and mean triage time."""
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
        verdict_counts = {
            row["analyst_verdict"]: int(row["cnt"])
            for row in conn.execute(
                """
                SELECT analyst_verdict, COUNT(*) AS cnt
                FROM alerts
                WHERE analyst_verdict IS NOT NULL
                GROUP BY analyst_verdict
                """
            ).fetchall()
        }
        triage_row = conn.execute(
            """
            SELECT AVG(MAX(0.0, (julianday(verdict_at) - julianday(created_at)) * 86400.0)) AS avg_sec
            FROM alerts
            WHERE verdict_at IS NOT NULL
            """
        ).fetchone()
    tp = verdict_counts.get("confirmed_tp", 0)
    fp = verdict_counts.get("false_positive", 0)
    measured_fpr = round(fp / (tp + fp), 4) if (tp + fp) > 0 else None
    avg_sec = triage_row["avg_sec"] if triage_row is not None else None
    return {
        "total_alerts": total,
        "by_severity": by_severity,
        "by_label": by_label,
        "verdict_counts": verdict_counts,
        "measured_fpr": measured_fpr,
        "mean_triage_seconds": round(float(avg_sec), 1) if avg_sec is not None else None,
    }
