"""Mocked offline unit tests for Phase 10 extras (MITRE mapping + Telegram notifier)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import httpx
import joblib
import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient
from sklearn.ensemble import RandomForestClassifier

from api.main import create_app
from api.notifier import is_telegram_configured, notify_high_severity_alert
from api.reporter import build_incident_prompt, generate_fallback_report
from src.mitre import map_label_to_mitre
from src.preprocess import fit_schema, save_schema


def test_mitre_mapping_common_classes() -> None:
    assert map_label_to_mitre("DDoS")["technique_id"] == "T1498"
    assert map_label_to_mitre("PortScan")["technique_id"] == "T1046"
    assert map_label_to_mitre("FTP-Patator")["technique_id"] == "T1110"
    assert map_label_to_mitre("Web Attack - Brute Force")["technique_id"] == "T1190"
    assert map_label_to_mitre("Bot")["technique_id"] == "T1071"
    assert map_label_to_mitre("Infiltration")["technique_id"] == "T1021"
    assert map_label_to_mitre("Heartbleed")["technique_id"] == "T1552"
    assert map_label_to_mitre("BENIGN") is None
    assert map_label_to_mitre("UnknownCustomClass") is None


def test_mitre_context_included_in_ollama_prompt_and_fallback() -> None:
    alert = {
        "id": 7,
        "created_at": "2026-12-30 12:00:00",
        "source": "replay",
        "predicted_label": "DDoS",
        "confidence": 0.94,
        "severity": "CRITICAL",
        "mitre": map_label_to_mitre("DDoS"),
        "shap": [],
    }
    prompt = build_incident_prompt(alert)
    assert "T1498" in prompt
    assert "Network Denial of Service" in prompt

    fb = generate_fallback_report(alert)
    assert "T1498" in fb


def test_telegram_skips_when_unconfigured_or_low_severity(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)
    assert is_telegram_configured() is False

    res_unconf = notify_high_severity_alert(
        {"id": 1, "severity": "CRITICAL", "predicted_label": "DDoS", "confidence": 0.95}
    )
    assert res_unconf["skipped"] is True
    assert res_unconf["ok"] is False

    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "bot-token")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "chat-123")
    assert is_telegram_configured() is True

    res_low = notify_high_severity_alert(
        {"id": 2, "severity": "MEDIUM", "predicted_label": "PortScan", "confidence": 0.8}
    )
    assert res_low["skipped"] is True


def test_telegram_sends_high_severity_and_handles_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "bot-token")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "chat-123")
    captured = {}

    def fake_post(url: str, json: dict, timeout: float):
        captured["url"] = url
        captured["json"] = json
        resp = MagicMock()
        resp.status_code = 200
        return resp

    monkeypatch.setattr("api.notifier.httpx.post", fake_post)
    res = notify_high_severity_alert(
        {
            "id": 9,
            "severity": "CRITICAL",
            "predicted_label": "DDoS",
            "confidence": 0.98,
            "mitre": map_label_to_mitre("DDoS"),
            "shap": [{"feature": "Flow Bytes/s", "value": 5000.0, "shap_value": 0.4}],
        }
    )
    assert res["ok"] is True
    assert "bot-token/sendMessage" in captured["url"]
    assert "T1498" in captured["json"]["text"]

    def fail_post(*args, **kwargs):
        raise httpx.ConnectError("network down")

    monkeypatch.setattr("api.notifier.httpx.post", fail_post)
    res_err = notify_high_severity_alert(
        {"id": 10, "severity": "HIGH", "predicted_label": "Bot", "confidence": 0.9}
    )
    assert res_err["ok"] is False
    assert res_err["skipped"] is False


def test_api_attaches_mitre_metadata(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rng = np.random.default_rng(3)
    benign = rng.normal(loc=[10.0, 2.0, 100.0], scale=0.4, size=(20, 3))
    ddos = rng.normal(loc=[1.0, 50.0, 5000.0], scale=0.4, size=(20, 3))
    train_df = pd.DataFrame(
        np.vstack([benign, ddos]).astype(np.float32),
        columns=["Flow Duration", "Total Fwd Packets", "Flow Bytes/s"],
    )
    train_df["Label"] = ["BENIGN"] * 20 + ["DDoS"] * 20
    schema = fit_schema(train_df)
    schema_path = tmp_path / "feature_schema.json"
    save_schema(schema, schema_path)
    model = RandomForestClassifier(n_estimators=10, max_depth=4, random_state=42)
    model.fit(train_df[schema["feature_columns"]].to_numpy(dtype=np.float32), [0] * 20 + [1] * 20)
    model_path = tmp_path / "best_model.joblib"
    joblib.dump(model, model_path)
    meta_path = tmp_path / "model_metadata.json"
    meta_path.write_text(
        json.dumps(
            {
                "model_name": "rf_test",
                "class_labels": ["BENIGN", "DDoS"],
                "label_to_id": {"BENIGN": 0, "DDoS": 1},
                "id_to_label": {"0": "BENIGN", "1": "DDoS"},
                "benign_id": 0,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("IDS_MODEL_PATH", str(model_path))
    monkeypatch.setenv("IDS_SCHEMA_PATH", str(schema_path))
    monkeypatch.setenv("IDS_METADATA_PATH", str(meta_path))
    monkeypatch.setenv("IDS_DB_PATH", str(tmp_path / "alerts.db"))
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)

    with TestClient(create_app()) as tc:
        pred = tc.post(
            "/predict",
            json={"features": {"Flow Duration": 1.0, "Total Fwd Packets": 50.0, "Flow Bytes/s": 5000.0}},
        )
        assert pred.status_code == 200
        body = pred.json()
        assert body["mitre"]["technique_id"] == "T1498"

        alerts = tc.get("/alerts").json()["alerts"]
        assert alerts[0]["mitre"]["technique_id"] == "T1498"
