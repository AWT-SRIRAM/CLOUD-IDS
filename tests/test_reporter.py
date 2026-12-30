"""Mocked tests for the Phase 7 local Ollama reporter and API endpoint."""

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
from api.reporter import (
    REQUIRED_SECTIONS,
    OllamaUnavailableError,
    build_incident_prompt,
    check_report_grounding,
    generate_fallback_report,
    generate_ollama_report,
)
from src.preprocess import fit_schema, save_schema


def _sample_attack_alert() -> dict:
    return {
        "id": 42,
        "created_at": "2026-12-30 10:00:00",
        "source": "replay",
        "predicted_label": "DDoS",
        "confidence": 0.96,
        "severity": "CRITICAL",
        "shap": [
            {
                "feature": "Flow Bytes/s",
                "value": 5000.0,
                "shap_value": 0.42,
                "direction": "supports_prediction",
                "risk_effect": "increases_risk",
            }
        ],
    }


def _valid_report(alert_id: int = 42, label: str = "DDoS") -> str:
    return (
        f"## Summary\nAlert {alert_id} flagged {label} activity.\n\n"
        f"## Classification & Severity\nLabel: {label}, Severity: CRITICAL.\n\n"
        f"## Key SHAP Evidence\n- Flow Bytes/s increased risk.\n\n"
        f"## Recommended Actions\n- Investigate correlated logs.\n\n"
        f"## Verification Checklist\n- Alert {alert_id} matches raw record."
    )


def test_build_prompt_contains_fixed_sections_and_anti_hallucination_rules() -> None:
    alert = _sample_attack_alert()
    prompt = build_incident_prompt(alert)
    for section in REQUIRED_SECTIONS:
        assert section in prompt
    assert "Do NOT invent IP addresses" in prompt
    assert "Flow Bytes/s" in prompt
    assert "risk_effect=increases_risk" in prompt

    # BENIGN alert includes explicit non-attack instruction
    benign = dict(alert, predicted_label="BENIGN", severity="INFO")
    benign_prompt = build_incident_prompt(benign)
    assert "Do NOT describe this event as an attack" in benign_prompt


def test_check_report_grounding_passes_and_catches_hallucinations() -> None:
    alert = _sample_attack_alert()
    good = check_report_grounding(_valid_report(42, "DDoS"), alert)
    assert good["grounding_passed"] is True
    assert good["grounding_warnings"] == []

    bad_text = "## Summary\nDetected CVE-2024-9999 from 192.168.1.99."
    bad = check_report_grounding(bad_text, alert)
    assert bad["grounding_passed"] is False
    assert any("Missing required section" in w for w in bad["grounding_warnings"])
    assert any("192.168.1.99" in w for w in bad["grounding_warnings"])
    assert any("CVE-2024-9999" in w for w in bad["grounding_warnings"])


def test_generate_ollama_report_success_and_low_temperature(monkeypatch: pytest.MonkeyPatch) -> None:
    captured = {}

    def fake_post(url: str, json: dict, timeout: float):
        captured["url"] = url
        captured["json"] = json
        captured["timeout"] = timeout
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"response": _valid_report(42, "DDoS")}
        return mock_resp

    monkeypatch.setattr("api.reporter.httpx.post", fake_post)
    text = generate_ollama_report(_sample_attack_alert(), base_url="http://127.0.0.1:11434", model="llama3.2:3b")
    assert "## Summary" in text
    assert captured["url"] == "http://127.0.0.1:11434/api/generate"
    assert captured["json"]["stream"] is False
    assert captured["json"]["options"]["temperature"] == 0.1


def test_generate_ollama_report_404_gives_pull_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_post(url: str, json: dict, timeout: float):
        mock_resp = MagicMock()
        mock_resp.status_code = 404
        mock_resp.text = "model not found"
        return mock_resp

    monkeypatch.setattr("api.reporter.httpx.post", fake_post)
    with pytest.raises(OllamaUnavailableError, match="ollama pull llama3.2:3b"):
        generate_ollama_report(_sample_attack_alert(), model="llama3.2:3b")


def test_generate_ollama_report_connection_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_post(url: str, json: dict, timeout: float):
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr("api.reporter.httpx.post", fake_post)
    with pytest.raises(OllamaUnavailableError, match="Could not connect"):
        generate_ollama_report(_sample_attack_alert())


def test_fallback_report_passes_grounding() -> None:
    alert = _sample_attack_alert()
    text = generate_fallback_report(alert)
    g = check_report_grounding(text, alert)
    assert g["grounding_passed"] is True


@pytest.fixture()
def api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rng = np.random.default_rng(1)
    benign = rng.normal(loc=[10.0, 2.0, 100.0], scale=0.4, size=(20, 3))
    ddos = rng.normal(loc=[1.0, 50.0, 5000.0], scale=0.4, size=(20, 3))
    X = np.vstack([benign, ddos]).astype(np.float32)
    labels = ["BENIGN"] * 20 + ["DDoS"] * 20
    train_df = pd.DataFrame(X, columns=["Flow Duration", "Total Fwd Packets", "Flow Bytes/s"])
    train_df["Label"] = labels
    schema = fit_schema(train_df)
    schema_path = tmp_path / "feature_schema.json"
    save_schema(schema, schema_path)
    model = RandomForestClassifier(n_estimators=10, max_depth=4, random_state=42)
    y = np.array([0] * 20 + [1] * 20, dtype=np.int32)
    model.fit(train_df[schema["feature_columns"]].to_numpy(dtype=np.float32), y)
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
    with TestClient(create_app()) as tc:
        yield tc


def test_report_endpoint_lifecycle(api_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    # Missing alert -> 404
    assert api_client.post("/alerts/999/report").status_code == 404

    # Create an alert via /predict
    pred = api_client.post(
        "/predict",
        json={"features": {"Flow Duration": 1.0, "Total Fwd Packets": 50.0, "Flow Bytes/s": 5000.0}},
    ).json()
    alert_id = pred["alert_id"]
    assert alert_id is not None

    # Offline Ollama -> 503
    def fail_ollama(alert, **kwargs):
        raise OllamaUnavailableError("Ollama offline")

    monkeypatch.setattr("api.main.generate_ollama_report", fail_ollama)
    r503 = api_client.post(f"/alerts/{alert_id}/report")
    assert r503.status_code == 503

    # Opt-in fallback -> 200 and persisted
    rfb = api_client.post(f"/alerts/{alert_id}/report", params={"use_fallback": "true"})
    assert rfb.status_code == 200
    fb_body = rfb.json()
    assert fb_body["generator"] == "deterministic_fallback"
    assert fb_body["grounding_passed"] is True
    assert fb_body["cached"] is False

    # Cached return when force=false
    rcache = api_client.post(f"/alerts/{alert_id}/report")
    assert rcache.status_code == 200
    assert rcache.json()["cached"] is True
    assert rcache.json()["generator"] == "cached"

    # Force regeneration with mocked Ollama
    monkeypatch.setattr("api.main.generate_ollama_report", lambda alert, **kw: _valid_report(alert_id, "DDoS"))
    rforce = api_client.post(f"/alerts/{alert_id}/report", params={"force": "true"})
    assert rforce.status_code == 200
    assert rforce.json()["cached"] is False
    assert rforce.json()["generator"].startswith("ollama:")
    assert rforce.json()["grounding_passed"] is True
