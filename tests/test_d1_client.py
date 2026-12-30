"""Mocked offline unit tests for api/d1_client.py (Phase 8)."""

from __future__ import annotations

from unittest.mock import MagicMock

import httpx
import pytest

from api.d1_client import (
    D1_INSERT_ALERT_SQL,
    insert_alert_d1,
    is_d1_configured,
)


def _clear_d1_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CF_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("CF_D1_DATABASE_ID", raising=False)
    monkeypatch.delenv("CF_API_TOKEN", raising=False)


def _set_d1_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CF_ACCOUNT_ID", "acct-123")
    monkeypatch.setenv("CF_D1_DATABASE_ID", "db-456")
    monkeypatch.setenv("CF_API_TOKEN", "tok-secret")


def test_is_d1_configured_and_graceful_skip(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_d1_env(monkeypatch)
    assert is_d1_configured() is False

    # Partial config still counts as unconfigured
    monkeypatch.setenv("CF_ACCOUNT_ID", "acct-123")
    assert is_d1_configured() is False

    # Must skip cleanly without calling network
    called = False

    def fail_post(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("httpx.post should not be called when D1 is unconfigured")

    monkeypatch.setattr("api.d1_client.httpx.post", fail_post)
    res = insert_alert_d1(
        predicted_label="DDoS",
        confidence=0.95,
        severity="CRITICAL",
        shap_reasons=[{"feature": "Flow Bytes/s", "shap_value": 0.4}],
    )
    assert called is False
    assert res["ok"] is False
    assert res["skipped"] is True


def test_insert_alert_d1_uses_parameterized_sql_over_https(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_d1_env(monkeypatch)
    assert is_d1_configured() is True
    captured = {}

    def fake_post(url: str, headers: dict, json: dict, timeout: float):
        captured["url"] = url
        captured["headers"] = headers
        captured["json"] = json
        captured["timeout"] = timeout
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"success": True, "result": [{"meta": {"changes": 1}}]}
        return mock_resp

    monkeypatch.setattr("api.d1_client.httpx.post", fake_post)
    malicious_label = "DDoS'; DROP TABLE alerts;--"
    res = insert_alert_d1(
        predicted_label=malicious_label,
        confidence=0.91,
        severity="CRITICAL",
        shap_reasons=[{"feature": "Flow Bytes/s", "shap_value": 0.35}],
        source="hf_space",
    )

    assert res["ok"] is True
    assert res["skipped"] is False
    assert captured["url"] == "https://api.cloudflare.com/client/v4/accounts/acct-123/d1/database/db-456/query"
    assert captured["headers"]["Authorization"] == "Bearer tok-secret"
    # Verify strictly parameterized SQL — untrusted value MUST be in params, never interpolated into sql
    assert captured["json"]["sql"] == D1_INSERT_ALERT_SQL
    assert "DROP TABLE" not in captured["json"]["sql"]
    assert captured["json"]["params"][1] == malicious_label
    assert captured["json"]["params"][3] == "CRITICAL"


def test_insert_alert_d1_handles_http_errors_and_timeouts(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_d1_env(monkeypatch)

    def http_500(*args, **kwargs):
        mock_resp = MagicMock()
        mock_resp.status_code = 500
        mock_resp.text = "internal error"
        return mock_resp

    monkeypatch.setattr("api.d1_client.httpx.post", http_500)
    r500 = insert_alert_d1(
        predicted_label="PortScan",
        confidence=0.80,
        severity="MEDIUM",
        shap_reasons=[],
    )
    assert r500["ok"] is False
    assert r500["skipped"] is False
    assert "HTTP 500" in r500["error"]

    def raise_timeout(*args, **kwargs):
        raise httpx.ReadTimeout("timed out")

    monkeypatch.setattr("api.d1_client.httpx.post", raise_timeout)
    rto = insert_alert_d1(
        predicted_label="PortScan",
        confidence=0.80,
        severity="MEDIUM",
        shap_reasons=[],
    )
    assert rto["ok"] is False
    assert "timed out" in rto["error"]
