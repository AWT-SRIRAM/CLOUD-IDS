"""Mocked offline unit tests for api/d1_client.py (Phase 8 + Wave 1 burst dedup)."""

from __future__ import annotations

from unittest.mock import MagicMock

import httpx
import pytest

from api.d1_client import (
    D1_FIND_RECENT_ALERT_SQL,
    D1_FOLD_ALERT_SQL,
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

    monkeypatch.setenv("CF_ACCOUNT_ID", "acct-123")
    assert is_d1_configured() is False

    def fail_post(*args, **kwargs):
        raise AssertionError("httpx.post should not be called when D1 is unconfigured")

    monkeypatch.setattr("api.d1_client.httpx.post", fail_post)
    res = insert_alert_d1(
        predicted_label="DDoS",
        confidence=0.95,
        severity="CRITICAL",
        shap_reasons=[{"feature": "Flow Bytes/s", "shap_value": 0.4}],
    )
    assert res["ok"] is False
    assert res["skipped"] is True
    assert res["folded"] is False


def test_insert_alert_d1_uses_parameterized_sql_over_https(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_d1_env(monkeypatch)
    calls = []

    def fake_post(url: str, headers: dict, json: dict, timeout: float):
        calls.append({"url": url, "headers": headers, "json": json, "timeout": timeout})
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        if json["sql"] == D1_FIND_RECENT_ALERT_SQL:
            mock_resp.json.return_value = {"success": True, "result": [{"results": []}]}
        else:
            mock_resp.json.return_value = {"success": True, "result": [{"meta": {"changes": 1, "last_row_id": 77}}]}
        return mock_resp

    monkeypatch.setattr("api.d1_client.httpx.post", fake_post)
    malicious_label = "DDoS'; DROP TABLE alerts;--"
    res = insert_alert_d1(
        predicted_label=malicious_label,
        confidence=0.91,
        severity="CRITICAL",
        shap_reasons=[{"feature": "Flow Bytes/s", "shap_value": 0.35}],
        source="hf_space",
        evidence_score=70,
        pipeline_trace=[{"step": "ml_score", "status": "COMPLETED", "detail": "ok"}],
    )

    assert res["ok"] is True
    assert res["folded"] is False
    assert res["alert_id"] == 77
    assert len(calls) == 2
    assert calls[0]["url"] == "https://api.cloudflare.com/client/v4/accounts/acct-123/d1/database/db-456/query"
    assert calls[0]["headers"]["Authorization"] == "Bearer tok-secret"
    # Strictly parameterized SQL — untrusted label never interpolated
    assert calls[1]["json"]["sql"] == D1_INSERT_ALERT_SQL
    assert "DROP TABLE" not in calls[1]["json"]["sql"]
    assert calls[1]["json"]["params"][1] == malicious_label
    assert calls[1]["json"]["params"][6] == 70


def test_insert_alert_d1_folds_recent_burst(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_d1_env(monkeypatch)
    calls = []

    def fake_post(url: str, headers: dict, json: dict, timeout: float):
        calls.append(json)
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        if json["sql"] == D1_FIND_RECENT_ALERT_SQL:
            mock_resp.json.return_value = {"success": True, "result": [{"results": [{"id": 12, "repeat_count": 3}]}]}
        else:
            mock_resp.json.return_value = {"success": True, "result": [{"meta": {"changes": 1}}]}
        return mock_resp

    monkeypatch.setattr("api.d1_client.httpx.post", fake_post)
    res = insert_alert_d1(
        predicted_label="DoS Hulk",
        confidence=0.98,
        severity="HIGH",
        shap_reasons=[],
        source="hf_space_csv",
    )
    assert res["ok"] is True
    assert res["folded"] is True
    assert res["alert_id"] == 12
    assert calls[1]["sql"] == D1_FOLD_ALERT_SQL
    assert calls[1]["params"][4] == 12


def test_insert_alert_d1_handles_http_errors_and_timeouts(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_d1_env(monkeypatch)

    def http_500(*args, **kwargs):
        mock_resp = MagicMock()
        mock_resp.status_code = 500
        mock_resp.text = "internal error"
        return mock_resp

    monkeypatch.setattr("api.d1_client.httpx.post", http_500)
    r500 = insert_alert_d1(predicted_label="PortScan", confidence=0.80, severity="MEDIUM", shap_reasons=[])
    assert r500["ok"] is False
    assert r500["skipped"] is False
    assert "HTTP 500" in r500["error"]

    def raise_timeout(*args, **kwargs):
        raise httpx.ReadTimeout("timed out")

    monkeypatch.setattr("api.d1_client.httpx.post", raise_timeout)
    rto = insert_alert_d1(predicted_label="PortScan", confidence=0.80, severity="MEDIUM", shap_reasons=[])
    assert rto["ok"] is False
    assert "timed out" in rto["error"]
