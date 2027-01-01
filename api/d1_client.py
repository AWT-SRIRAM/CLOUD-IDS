"""Parameterized Cloudflare D1 REST API client for CLOUD-IDS (Phase 8 + Wave 1).

Used by hf_space/app.py over HTTPS port 443 because Hugging Face Spaces
block outbound non-web ports (e.g., direct Postgres 5432).

All SQL reads/writes use strictly parameterized queries (`params` array) — never
string interpolation. Supports 5-minute burst deduplication, evidence_score, and
per-alert pipeline traces. Fails gracefully when Cloudflare env vars are unset.
"""

from __future__ import annotations

import json
import os
from typing import Any

import httpx

DEFAULT_DEDUP_WINDOW_SECONDS = 300

D1_FIND_RECENT_ALERT_SQL = (
    "SELECT id, repeat_count FROM alerts "
    "WHERE source = ? AND predicted_label = ? AND severity = ? "
    "AND COALESCE(last_seen_at, created_at) >= datetime('now', ?) "
    "ORDER BY COALESCE(last_seen_at, created_at) DESC, id DESC LIMIT 1"
)

D1_FOLD_ALERT_SQL = (
    "UPDATE alerts SET repeat_count = repeat_count + 1, "
    "last_seen_at = datetime('now'), "
    "confidence = MAX(confidence, ?), "
    "report_text = COALESCE(report_text, ?), "
    "evidence_score = COALESCE(?, evidence_score), "
    "pipeline_trace_json = COALESCE(?, pipeline_trace_json) "
    "WHERE id = ?"
)

D1_INSERT_ALERT_SQL = (
    "INSERT INTO alerts ("
    "source, predicted_label, confidence, severity, shap_json, report_text, "
    "repeat_count, last_seen_at, evidence_score, pipeline_trace_json"
    ") VALUES (?, ?, ?, ?, ?, ?, 1, datetime('now'), ?, ?)"
)


def get_d1_config() -> dict[str, str]:
    """Read Cloudflare D1 REST API settings from environment."""
    return {
        "account_id": os.getenv("CF_ACCOUNT_ID", "").strip(),
        "database_id": os.getenv("CF_D1_DATABASE_ID", "").strip(),
        "api_token": os.getenv("CF_API_TOKEN", "").strip(),
    }


def is_d1_configured() -> bool:
    """Return True only when all required Cloudflare D1 env vars are non-empty."""
    cfg = get_d1_config()
    return bool(cfg["account_id"] and cfg["database_id"] and cfg["api_token"])


def build_d1_query_url(account_id: str, database_id: str) -> str:
    """Construct the official Cloudflare D1 REST query URL (HTTPS port 443)."""
    return (
        f"https://api.cloudflare.com/client/v4/accounts/{account_id}"
        f"/d1/database/{database_id}/query"
    )


def _post_d1_query(
    *,
    url: str,
    headers: dict[str, str],
    sql: str,
    params: list[Any],
    timeout: float,
) -> tuple[bool, str | None, dict[str, Any] | None]:
    try:
        resp = httpx.post(url, headers=headers, json={"sql": sql, "params": params}, timeout=timeout)
    except httpx.TimeoutException as exc:
        return False, f"D1 request timed out: {exc}", None
    except httpx.HTTPError as exc:
        return False, f"D1 HTTP error: {exc}", None

    if resp.status_code >= 400:
        return False, f"D1 returned HTTP {resp.status_code}: {resp.text[:240]}", None

    try:
        body = resp.json()
    except ValueError:
        return False, "D1 returned invalid JSON.", None

    if not body.get("success", False):
        return False, f"D1 query reported success=false: {body.get('errors')}", body

    return True, None, body


def find_recent_alert_d1(
    *,
    predicted_label: str,
    severity: str,
    source: str = "hf_space",
    dedup_window_seconds: int = DEFAULT_DEDUP_WINDOW_SECONDS,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Check if an identical alert already exists within the dedup window.

    Returns {ok, skipped, alert_id, repeat_count, error} so callers can skip
    redundant Gemini API calls when a burst duplicate will simply be folded.
    """
    cfg = get_d1_config()
    if not (cfg["account_id"] and cfg["database_id"] and cfg["api_token"]) or dedup_window_seconds <= 0:
        return {"ok": False, "skipped": True, "alert_id": None, "repeat_count": 0, "error": None}

    url = build_d1_query_url(cfg["account_id"], cfg["database_id"])
    headers = {
        "Authorization": f"Bearer {cfg['api_token']}",
        "Content-Type": "application/json",
    }
    modifier = f"-{int(dedup_window_seconds)} seconds"
    ok, err, body = _post_d1_query(
        url=url,
        headers=headers,
        sql=D1_FIND_RECENT_ALERT_SQL,
        params=[str(source), str(predicted_label), str(severity), modifier],
        timeout=timeout,
    )
    if not ok:
        return {"ok": False, "skipped": False, "alert_id": None, "repeat_count": 0, "error": err}

    results = (body or {}).get("result") or []
    rows = results[0].get("results") if results and isinstance(results[0], dict) else []
    if rows and rows[0].get("id") is not None:
        return {
            "ok": True,
            "skipped": False,
            "alert_id": int(rows[0]["id"]),
            "repeat_count": int(rows[0].get("repeat_count") or 1),
            "error": None,
        }
    return {"ok": True, "skipped": False, "alert_id": None, "repeat_count": 0, "error": None}


def insert_alert_d1(
    *,
    predicted_label: str,
    confidence: float,
    severity: str,
    shap_reasons: list[dict[str, Any]],
    source: str = "hf_space",
    report_text: str | None = None,
    evidence_score: int | None = None,
    pipeline_trace: list[dict[str, Any]] | None = None,
    dedup_window_seconds: int = DEFAULT_DEDUP_WINDOW_SECONDS,
    known_recent_id: int | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Persist a flagged alert to Cloudflare D1 (folding duplicates in a 5-min window).

    Never raises when D1 is unconfigured or unreachable; returns:
        {ok, skipped, folded, alert_id, error, data}
    """
    cfg = get_d1_config()
    if not (cfg["account_id"] and cfg["database_id"] and cfg["api_token"]):
        return {
            "ok": False,
            "skipped": True,
            "folded": False,
            "alert_id": None,
            "error": "Cloudflare D1 env vars (CF_ACCOUNT_ID, CF_D1_DATABASE_ID, CF_API_TOKEN) are not set.",
            "data": None,
        }

    url = build_d1_query_url(cfg["account_id"], cfg["database_id"])
    headers = {
        "Authorization": f"Bearer {cfg['api_token']}",
        "Content-Type": "application/json",
    }
    trace_json = json.dumps(pipeline_trace) if pipeline_trace is not None else None

    target_fold_id = known_recent_id
    if target_fold_id is None and dedup_window_seconds > 0:
        modifier = f"-{int(dedup_window_seconds)} seconds"
        ok, err, body = _post_d1_query(
            url=url,
            headers=headers,
            sql=D1_FIND_RECENT_ALERT_SQL,
            params=[str(source), str(predicted_label), str(severity), modifier],
            timeout=timeout,
        )
        if not ok:
            return {
                "ok": False,
                "skipped": False,
                "folded": False,
                "alert_id": None,
                "error": err,
                "data": body,
            }
        results = (body or {}).get("result") or []
        rows = results[0].get("results") if results and isinstance(results[0], dict) else []
        if rows and rows[0].get("id") is not None:
            target_fold_id = int(rows[0]["id"])

    if target_fold_id is not None:
        f_ok, f_err, f_body = _post_d1_query(
            url=url,
            headers=headers,
            sql=D1_FOLD_ALERT_SQL,
            params=[
                float(confidence),
                report_text,
                evidence_score,
                trace_json,
                int(target_fold_id),
            ],
            timeout=timeout,
        )
        return {
            "ok": f_ok,
            "skipped": False,
            "folded": bool(f_ok),
            "alert_id": int(target_fold_id) if f_ok else None,
            "error": f_err,
            "data": f_body,
        }

    ok, err, body = _post_d1_query(
        url=url,
        headers=headers,
        sql=D1_INSERT_ALERT_SQL,
        params=[
            str(source),
            str(predicted_label),
            float(confidence),
            str(severity),
            json.dumps(shap_reasons),
            report_text,
            evidence_score,
            trace_json,
        ],
        timeout=timeout,
    )
    alert_id = None
    if ok and body:
        results = body.get("result") or []
        if results and isinstance(results[0], dict):
            alert_id = (results[0].get("meta") or {}).get("last_row_id")
    return {
        "ok": ok,
        "skipped": False,
        "folded": False,
        "alert_id": int(alert_id) if alert_id is not None else None,
        "error": err,
        "data": body,
    }
