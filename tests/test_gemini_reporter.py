"""Mocked offline unit tests for api/gemini_reporter.py (Phase 8 online LLM reports)."""

from __future__ import annotations

from unittest.mock import MagicMock

import httpx
import pytest

from api.gemini_reporter import (
    DEFAULT_GEMINI_MODEL,
    build_gemini_endpoint,
    generate_gemini_report,
    get_max_batch_reports,
    is_gemini_configured,
)


def _sample_alert() -> dict:
    return {
        "id": "pending-d1",
        "created_at": "2026-12-31 14:30:00 UTC",
        "source": "hf_space",
        "predicted_label": "DoS Hulk",
        "confidence": 0.9921,
        "severity": "CRITICAL",
        "mitre": {
            "technique_id": "T1498",
            "technique_name": "Network Denial of Service",
            "tactic": "Impact",
        },
        "shap": [
            {
                "feature": "Flow IAT Min",
                "value": 1.0,
                "shap_value": 0.82,
                "direction": "supports_prediction",
                "risk_effect": "increases_risk",
            }
        ],
    }


def _valid_report() -> str:
    return (
        "## Summary\nAlert pending-d1 flagged DoS Hulk activity (T1498).\n\n"
        "## Classification & Severity\nPredicted Label: DoS Hulk, Severity: CRITICAL.\n\n"
        "## Key SHAP Evidence\n- Flow IAT Min increased risk.\n\n"
        "## Recommended Actions\n- Review traffic bursts and correlate with firewall logs.\n\n"
        "## Verification Checklist\n- Confirmed alert pending-d1 fields match raw output."
    )


def test_unconfigured_skips_cleanly_without_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    assert is_gemini_configured() is False

    def fail_post(*args, **kwargs):
        raise AssertionError("httpx.post must not be called when GEMINI_API_KEY is unset")

    monkeypatch.setattr("api.gemini_reporter.httpx.post", fail_post)
    res = generate_gemini_report(_sample_alert())
    assert res["ok"] is False
    assert res["skipped"] is True
    assert res["report_text"] is None


def test_max_batch_reports_clamping(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GEMINI_MAX_REPORTS_PER_BATCH", raising=False)
    assert get_max_batch_reports() == 5
    monkeypatch.setenv("GEMINI_MAX_REPORTS_PER_BATCH", "999")
    assert get_max_batch_reports() == 25
    monkeypatch.setenv("GEMINI_MAX_REPORTS_PER_BATCH", "-3")
    assert get_max_batch_reports() == 0
    monkeypatch.setenv("GEMINI_MAX_REPORTS_PER_BATCH", "invalid")
    assert get_max_batch_reports() == 5


def test_generate_gemini_report_header_auth_and_grounding(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "test-secret-key-xyz")
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    assert is_gemini_configured() is True

    captured: dict = {}

    def fake_post(url: str, headers: dict, json: dict, timeout: float):
        captured["url"] = url
        captured["headers"] = headers
        captured["json"] = json
        captured["timeout"] = timeout
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "candidates": [
                {
                    "content": {
                        "parts": [{"text": _valid_report()}],
                        "role": "model",
                    }
                }
            ]
        }
        return mock_resp

    monkeypatch.setattr("api.gemini_reporter.httpx.post", fake_post)
    res = generate_gemini_report(_sample_alert())

    assert res["ok"] is True
    assert res["skipped"] is False
    assert res["model"] == DEFAULT_GEMINI_MODEL
    assert res["grounding_passed"] is True
    assert res["grounding_warnings"] == []
    assert "## Summary" in res["report_text"]
    # Key must travel in x-goog-api-key header, NEVER in URL query string
    assert captured["url"] == build_gemini_endpoint(DEFAULT_GEMINI_MODEL)
    assert "test-secret-key-xyz" not in captured["url"]
    assert captured["headers"]["x-goog-api-key"] == "test-secret-key-xyz"
    assert captured["json"]["generationConfig"]["temperature"] == 0.1
    assert "T1498" in captured["json"]["contents"][0]["parts"][0]["text"]


def test_generate_gemini_report_handles_429_errors_and_redacts_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "AIzaFakeSecret123"
    monkeypatch.setenv("GEMINI_API_KEY", secret)

    def http_429(*args, **kwargs):
        mock_resp = MagicMock()
        mock_resp.status_code = 429
        mock_resp.text = "quota exceeded"
        return mock_resp

    monkeypatch.setattr("api.gemini_reporter.httpx.post", http_429)
    r429 = generate_gemini_report(_sample_alert())
    assert r429["ok"] is False
    assert r429["skipped"] is False
    assert "429" in r429["error"]

    def http_403(*args, **kwargs):
        mock_resp = MagicMock()
        mock_resp.status_code = 403
        mock_resp.text = f"invalid key {secret}"
        return mock_resp

    monkeypatch.setattr("api.gemini_reporter.httpx.post", http_403)
    r403 = generate_gemini_report(_sample_alert())
    assert r403["ok"] is False
    assert secret not in r403["error"]
    assert "[REDACTED]" in r403["error"]

    def raise_timeout(*args, **kwargs):
        raise httpx.ReadTimeout("timed out")

    monkeypatch.setattr("api.gemini_reporter.httpx.post", raise_timeout)
    rto = generate_gemini_report(_sample_alert())
    assert rto["ok"] is False
    assert "timed out" in rto["error"]
    assert rto["report_text"] is None
