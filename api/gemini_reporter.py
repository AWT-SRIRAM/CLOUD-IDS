"""Opt-in Gemini REST API incident reporter for CLOUD-IDS (Phase 8 online LLM mode).

Uses Google AI Studio's generateContent REST endpoint over HTTPS port 443 via
httpx (zero extra dependencies, zero ZeroGPU quota consumed). Reuses the strict
5-section anti-hallucination prompt and grounding checker from api/reporter.py.

Never raises when GEMINI_API_KEY is unset, rate-limited, or unreachable.
"""

from __future__ import annotations

import os
from typing import Any

import httpx

from api.reporter import build_incident_prompt, check_report_grounding

# Official free-tier replacement for deprecated gemini-2.5-flash (Dec 2026).
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
DEFAULT_GEMINI_TIMEOUT = 20.0
DEFAULT_MAX_BATCH_REPORTS = 5
GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"


def get_gemini_config() -> tuple[str, str, float]:
    """Read Gemini API key, model name, and timeout from environment."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    model = os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL
    try:
        timeout = float(os.getenv("GEMINI_TIMEOUT_SECONDS", str(DEFAULT_GEMINI_TIMEOUT)))
    except ValueError:
        timeout = DEFAULT_GEMINI_TIMEOUT
    return api_key, model, max(1.0, timeout)


def get_max_batch_reports() -> int:
    """Read max Gemini reports generated per batch CSV upload (clamped 0..25)."""
    raw = os.getenv("GEMINI_MAX_REPORTS_PER_BATCH", str(DEFAULT_MAX_BATCH_REPORTS)).strip()
    try:
        val = int(raw)
    except ValueError:
        val = DEFAULT_MAX_BATCH_REPORTS
    return max(0, min(val, 25))


def is_gemini_configured() -> bool:
    """Return True only when GEMINI_API_KEY is set and non-empty."""
    return bool(os.getenv("GEMINI_API_KEY", "").strip())


def build_gemini_endpoint(model: str) -> str:
    """Construct the official Gemini v1beta generateContent REST URL."""
    clean_model = model.strip()
    if clean_model.startswith("models/"):
        clean_model = clean_model[len("models/"):]
    return f"{GEMINI_API_BASE}/{clean_model}:generateContent"


def _sanitize_error(text: str, secret: str) -> str:
    cleaned = (text or "").strip().replace("\n", " ")[:240]
    if secret:
        cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


def _extract_candidate_text(body: dict[str, Any]) -> str:
    candidates = body.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        return ""
    first = candidates[0] if isinstance(candidates[0], dict) else {}
    content = first.get("content") if isinstance(first.get("content"), dict) else {}
    parts = content.get("parts")
    if not isinstance(parts, list):
        return ""
    chunks = [
        str(part.get("text", "")).strip()
        for part in parts
        if isinstance(part, dict) and part.get("text")
    ]
    return "\n".join(c for c in chunks if c).strip()


def generate_gemini_report(
    alert: dict[str, Any],
    *,
    api_key: str | None = None,
    model: str | None = None,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Generate a grounded 5-section Markdown incident report via Gemini REST API.

    Passes the API key in the `x-goog-api-key` header (never in the URL query string).
    Returns a structured dict:
        {ok, skipped, model, report_text, grounding_passed, grounding_warnings, error}
    """
    cfg_key, cfg_model, cfg_timeout = get_gemini_config()
    active_key = (cfg_key if api_key is None else api_key).strip()
    active_model = (cfg_model if model is None else model).strip() or DEFAULT_GEMINI_MODEL
    active_timeout = float(cfg_timeout if timeout is None else timeout)

    if not active_key:
        return {
            "ok": False,
            "skipped": True,
            "model": None,
            "report_text": None,
            "grounding_passed": None,
            "grounding_warnings": [],
            "error": "GEMINI_API_KEY is not set.",
        }

    endpoint = build_gemini_endpoint(active_model)
    headers = {
        "x-goog-api-key": active_key,
        "Content-Type": "application/json",
    }
    payload = {
        "contents": [
            {
                "parts": [
                    {
                        "text": build_incident_prompt(alert),
                    }
                ]
            }
        ],
        "generationConfig": {
            "temperature": 0.1,
            "maxOutputTokens": 650,
        },
    }

    try:
        resp = httpx.post(endpoint, headers=headers, json=payload, timeout=active_timeout)
    except httpx.TimeoutException as exc:
        return {
            "ok": False,
            "skipped": False,
            "model": active_model,
            "report_text": None,
            "grounding_passed": None,
            "grounding_warnings": [],
            "error": f"Gemini request timed out after {active_timeout:.0f}s: {_sanitize_error(str(exc), active_key)}",
        }
    except httpx.HTTPError as exc:
        return {
            "ok": False,
            "skipped": False,
            "model": active_model,
            "report_text": None,
            "grounding_passed": None,
            "grounding_warnings": [],
            "error": f"Gemini HTTP error: {_sanitize_error(str(exc), active_key)}",
        }

    if resp.status_code == 429:
        return {
            "ok": False,
            "skipped": False,
            "model": active_model,
            "report_text": None,
            "grounding_passed": None,
            "grounding_warnings": [],
            "error": "Gemini free-tier rate limit reached (HTTP 429).",
        }
    if resp.status_code >= 400:
        detail = _sanitize_error(resp.text, active_key)
        return {
            "ok": False,
            "skipped": False,
            "model": active_model,
            "report_text": None,
            "grounding_passed": None,
            "grounding_warnings": [],
            "error": f"Gemini returned HTTP {resp.status_code}: {detail}",
        }

    try:
        body = resp.json()
    except ValueError:
        return {
            "ok": False,
            "skipped": False,
            "model": active_model,
            "report_text": None,
            "grounding_passed": None,
            "grounding_warnings": [],
            "error": "Gemini returned invalid JSON.",
        }

    report_text = _extract_candidate_text(body)
    if not report_text:
        return {
            "ok": False,
            "skipped": False,
            "model": active_model,
            "report_text": None,
            "grounding_passed": None,
            "grounding_warnings": [],
            "error": "Gemini returned an empty response.",
        }

    grounding = check_report_grounding(report_text, alert)
    return {
        "ok": True,
        "skipped": False,
        "model": active_model,
        "report_text": report_text,
        "grounding_passed": grounding["grounding_passed"],
        "grounding_warnings": grounding["grounding_warnings"],
        "error": None,
    }
