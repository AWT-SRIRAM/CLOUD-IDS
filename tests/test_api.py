"""Automated tests for the Phase 5 FastAPI service and SQLite persistence layer."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient
from sklearn.ensemble import RandomForestClassifier

from api.database import update_alert_report
from api.main import MAX_BATCH_SIZE, create_app
from api.severity import classify_severity
from src.preprocess import fit_schema, save_schema


def _setup_synthetic_artifacts(tmp_path: Path) -> dict[str, Path]:
    rng = np.random.default_rng(7)
    benign = rng.normal(loc=[10.0, 2.0, 100.0], scale=0.5, size=(30, 3))
    ddos = rng.normal(loc=[1.0, 50.0, 5000.0], scale=0.5, size=(30, 3))
    portscan = rng.normal(loc=[5.0, 8.0, 800.0], scale=0.5, size=(30, 3))

    X = np.vstack([benign, ddos, portscan]).astype(np.float32)
    labels = ["BENIGN"] * 30 + ["DDoS"] * 30 + ["PortScan"] * 30
    train_df = pd.DataFrame(X, columns=["Flow Duration", "Total Fwd Packets", "Flow Bytes/s"])
    train_df["Label"] = labels

    schema = fit_schema(train_df)
    schema_path = tmp_path / "feature_schema.json"
    save_schema(schema, schema_path)

    class_labels = ["BENIGN", "DDoS", "PortScan"]
    label_to_id = {lbl: i for i, lbl in enumerate(class_labels)}
    y = np.array([label_to_id[lbl] for lbl in labels], dtype=np.int32)

    model = RandomForestClassifier(n_estimators=20, max_depth=5, random_state=42)
    model.fit(train_df[schema["feature_columns"]].to_numpy(dtype=np.float32), y)
    model_path = tmp_path / "best_model.joblib"
    joblib.dump(model, model_path)

    metadata = {
        "model_name": "random_forest_test",
        "class_labels": class_labels,
        "label_to_id": label_to_id,
        "id_to_label": {str(i): lbl for i, lbl in enumerate(class_labels)},
        "benign_id": 0,
    }
    metadata_path = tmp_path / "model_metadata.json"
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")

    db_path = tmp_path / "test_alerts.db"
    return {
        "model": model_path,
        "schema": schema_path,
        "metadata": metadata_path,
        "db": db_path,
    }


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    paths = _setup_synthetic_artifacts(tmp_path)
    monkeypatch.setenv("IDS_MODEL_PATH", str(paths["model"]))
    monkeypatch.setenv("IDS_SCHEMA_PATH", str(paths["schema"]))
    monkeypatch.setenv("IDS_METADATA_PATH", str(paths["metadata"]))
    monkeypatch.setenv("IDS_DB_PATH", str(paths["db"]))
    app = create_app()
    with TestClient(app) as tc:
        yield tc, paths["db"]


def test_severity_mapping() -> None:
    assert classify_severity("BENIGN", 0.99) == "INFO"
    assert classify_severity("DDoS", 0.95) == "CRITICAL"
    assert classify_severity("DDoS", 0.55) == "HIGH"
    assert classify_severity("PortScan", 0.90) == "MEDIUM"
    assert classify_severity("PortScan", 0.30) == "LOW"


def test_health_ready(client) -> None:
    tc, _ = client
    resp = tc.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["model_loaded"] is True
    assert body["db_ready"] is True
    assert body["classes"] == ["BENIGN", "DDoS", "PortScan"]


def test_predict_attack_persists_and_benign_does_not(client) -> None:
    tc, db_path = client

    benign_resp = tc.post(
        "/predict",
        json={"features": {"Flow Duration": 10.0, "Total Fwd Packets": 2.0, "Flow Bytes/s": 100.0}},
    )
    assert benign_resp.status_code == 200
    b = benign_resp.json()
    assert b["predicted_label"] == "BENIGN"
    assert b["is_attack"] is False
    assert b["severity"] == "INFO"
    assert b["persisted"] is False
    assert b["shap"][0]["risk_effect"] in {"decreases_risk", "increases_risk"}

    attack_resp = tc.post(
        "/predict",
        json={
            "features": {"Flow Duration": 1.0, "Total Fwd Packets": 50.0, "Flow Bytes/s": 5000.0},
            "source": "unit-test",
            "top_k": 3,
        },
    )
    assert attack_resp.status_code == 200
    a = attack_resp.json()
    assert a["predicted_label"] == "DDoS"
    assert a["is_attack"] is True
    assert a["severity"] == "CRITICAL"
    assert a["persisted"] is True
    assert a["alert_id"] is not None
    assert len(a["shap"]) == 3

    # Verify /alerts, /alerts/{id}, and update_alert_report hook (Phase 7)
    assert update_alert_report(a["alert_id"], "Test incident report", db_path=db_path) is True
    detail = tc.get(f"/alerts/{a['alert_id']}")
    assert detail.status_code == 200
    assert detail.json()["report_text"] == "Test incident report"
    assert detail.json()["source"] == "unit-test"


def test_predict_handles_messy_values_without_422(client) -> None:
    tc, _ = client
    resp = tc.post(
        "/predict",
        json={
            "features": {
                "Flow Duration": "Infinity",
                "Total Fwd Packets": "",
                "Flow Bytes/s": None,
            }
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["predicted_label"] in {"BENIGN", "DDoS", "PortScan"}
    assert len(body["shap"]) > 0


def test_batch_predict_filters_stats_and_404(client) -> None:
    tc, _ = client
    batch = tc.post(
        "/predict/batch",
        json={
            "source": "replay-test",
            "flows": [
                {"Flow Duration": 10.0, "Total Fwd Packets": 2.0, "Flow Bytes/s": 100.0},
                {"Flow Duration": 1.0, "Total Fwd Packets": 50.0, "Flow Bytes/s": 5000.0},
                {"Flow Duration": 5.0, "Total Fwd Packets": 8.0, "Flow Bytes/s": 800.0},
            ],
        },
    )
    assert batch.status_code == 200
    body = batch.json()
    assert body["total"] == 3
    assert body["attack_count"] == 2
    assert body["persisted_alerts"] == 2

    crit = tc.get("/alerts", params={"severity": "CRITICAL", "limit": 10})
    assert crit.status_code == 200
    assert crit.json()["count"] == 1
    assert crit.json()["alerts"][0]["predicted_label"] == "DDoS"

    stats = tc.get("/stats")
    assert stats.status_code == 200
    assert stats.json()["total_alerts"] == 2
    assert stats.json()["by_label"]["DDoS"] == 1
    assert stats.json()["by_label"]["PortScan"] == 1

    assert tc.get("/alerts/999999").status_code == 404


def test_batch_size_cap_enforced(client) -> None:
    tc, _ = client
    oversized = [{"Flow Duration": 1.0}] * (MAX_BATCH_SIZE + 1)
    resp = tc.post("/predict/batch", json={"flows": oversized})
    assert resp.status_code == 422


def test_degraded_mode_returns_503_when_model_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("IDS_MODEL_PATH", str(tmp_path / "missing.joblib"))
    monkeypatch.setenv("IDS_SCHEMA_PATH", str(tmp_path / "missing_schema.json"))
    monkeypatch.setenv("IDS_METADATA_PATH", str(tmp_path / "missing_meta.json"))
    monkeypatch.setenv("IDS_DB_PATH", str(tmp_path / "empty.db"))

    app = create_app()
    with TestClient(app) as tc:
        h = tc.get("/health")
        assert h.status_code == 200
        assert h.json()["status"] == "degraded"
        assert h.json()["model_loaded"] is False
        assert h.json()["db_ready"] is True

        p = tc.post("/predict", json={"features": {"Flow Duration": 1.0}})
        assert p.status_code == 503
