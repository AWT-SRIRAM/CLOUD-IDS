"""Parameterized Cloudflare D1 REST API client for CLOUD-IDS (Phase 8).

Used by hf_space/app.py over HTTPS port 443 because Hugging Face Spaces
block outbound non-web ports (e.g., direct Postgres 5432).

All SQL writes use strictly parameterized queries (`params` array) — never
string interpolation. Fails gracefully when Cloudflare env vars are unset.
"""

from __future__ import annotations

import json
import os
from typing import Any

import httpx

D1_INSERT_ALERT_SQL = (
    "INSERT INTO alerts (source, predicted_label, confidence, severity, shap_json, report_text) "
    "VALUES (?, ?, ?, ?, ?, ?)"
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


def insert_alert_d1(
    *,
    predicted_label: str,
    confidence: float,
    severity: str,
    shap_reasons: list[dict[str, Any]],
    source: str = "hf_space",
    report_text: str | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Persist a single flagged alert to Cloudflare D1 via HTTPS REST API.

    Never raises when D1 is unconfigured or unreachable; returns a structured
    status dict: {ok, skipped, error, data}.
    """
    cfg = get_d1_config()
    if not (cfg["account_id"] and cfg["database_id"] and cfg["api_token"]):
        return {
            "ok": False,
            "skipped": True,
            "error": "Cloudflare D1 env vars (CF_ACCOUNT_ID, CF_D1_DATABASE_ID, CF_API_TOKEN) are not set.",
            "data": None,
        }

    url = build_d1_query_url(cfg["account_id"], cfg["database_id"])
    headers = {
        "Authorization": f"Bearer {cfg['api_token']}",
        "Content-Type": "application/json",
    }
    payload = {
        "sql": D1_INSERT_ALERT_SQL,
        "params": [
            str(source),
            str(predicted_label),
            float(confidence),
            str(severity),
            json.dumps(shap_reasons),
            report_text,
        ],
    }

    try:
        resp = httpx.post(url, headers=headers, json=payload, timeout=timeout)
    except httpx.TimeoutException as exc:
        return {"ok": False, "skipped": False, "error": f"D1 request timed out: {exc}", "data": None}
    except httpx.HTTPError as exc:
        return {"ok": False, "skipped": False, "error": f"D1 HTTP error: {exc}", "data": None}

    if resp.status_code >= 400:
        return {
            "ok": False,
            "skipped": False,
            "error": f"D1 returned HTTP {resp.status_code}: {resp.text[:240]}",
            "data": None,
        }

    try:
        body = resp.json()
    except ValueError:
        return {"ok": False, "skipped": False, "error": "D1 returned invalid JSON.", "data": None}

    if not body.get("success", False):
        return {
            "ok": False,
            "skipped": False,
            "error": f"D1 query reported success=false: {body.get('errors')}",
            "data": body,
        }

    return {"ok": True, "skipped": False, "error": None, "data": body}
