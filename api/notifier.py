"""Optional Telegram notifier for HIGH / CRITICAL alerts (Phase 10).

Skips cleanly with zero errors when TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID
are unset so local dev, CSV replay, and CI tests are never affected.
"""

from __future__ import annotations

import os
from typing import Any

import httpx

NOTIFY_SEVERITIES = frozenset({"HIGH", "CRITICAL"})


def get_telegram_config() -> tuple[str, str]:
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    return token, chat_id


def is_telegram_configured() -> bool:
    token, chat_id = get_telegram_config()
    return bool(token and chat_id)


def format_alert_message(alert: dict[str, Any]) -> str:
    """Format a concise plain-text alert summary for Telegram."""
    alert_id = alert.get("id", "?")
    severity = str(alert.get("severity", "UNKNOWN")).upper()
    label = str(alert.get("predicted_label", "UNKNOWN"))
    conf = float(alert.get("confidence", 0.0))
    source = str(alert.get("source", "api"))
    mitre = alert.get("mitre")
    shap_items = alert.get("shap") or []

    lines = [
        f"[CLOUD-IDS] {severity} Alert #{alert_id}",
        f"Class: {label} ({conf:.2%})",
        f"Source: {source}",
    ]
    if isinstance(mitre, dict) and mitre.get("technique_id"):
        lines.append(
            f"MITRE ATT&CK: {mitre['technique_id']} ({mitre.get('tactic', '')})"
        )
    if shap_items:
        top = shap_items[0]
        lines.append(
            f"Top Feature: {top.get('feature', 'n/a')} "
            f"(value={top.get('value', 'n/a')}, shap={top.get('shap_value', 0.0)})"
        )
    return "\n".join(lines)


def notify_high_severity_alert(
    alert: dict[str, Any],
    *,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Send a Telegram message for HIGH/CRITICAL alerts when configured.

    Never raises; returns {ok, skipped, error}.
    """
    token, chat_id = get_telegram_config()
    if not (token and chat_id):
        return {"ok": False, "skipped": True, "error": "Telegram env vars not configured."}

    severity = str(alert.get("severity", "")).upper()
    if severity not in NOTIFY_SEVERITIES:
        return {"ok": False, "skipped": True, "error": f"Severity '{severity}' below notify threshold."}

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": format_alert_message(alert),
        "disable_web_page_preview": True,
    }
    try:
        resp = httpx.post(url, json=payload, timeout=timeout)
    except httpx.HTTPError as exc:
        return {"ok": False, "skipped": False, "error": f"Telegram HTTP error: {exc}"}

    if resp.status_code >= 400:
        return {
            "ok": False,
            "skipped": False,
            "error": f"Telegram returned HTTP {resp.status_code}: {resp.text[:200]}",
        }
    return {"ok": True, "skipped": False, "error": None}
