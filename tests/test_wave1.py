"""Unit tests for Wave 1 upgrades: input guard, playbooks, dedup, trace, verdicts."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient
from sklearn.ensemble import RandomForestClassifier

from api.database import init_db, insert_alert, list_alerts
from api.main import create_app
from src.playbooks import PLAYBOOKS, get_playbook
from src.preprocess import assess_feature_completeness, fit_schema, save_schema


def test_assess_feature_completeness_scores_and_rejects_sparse() -> None:
    schema = {"feature_columns": [f"f{i}" for i in range(10)]}
    full = {f"f{i}": float(i) for i in range(10)}
    res_full = assess_feature_completeness(full, schema)
    assert res_full["sufficient"] is True
    assert res_full["provided_count"] == 10
    assert res_full["evidence_score"] == 70

    sparse = {"f0": 1.0, "f1": "NaN", "f2": None, "f3": "Infinity"}
    res_sparse = assess_feature_completeness(sparse, schema)
    assert res_sparse["sufficient"] is False
    assert res_sparse["provided_count"] == 1
    assert res_sparse["evidence_score"] == 7


def test_playbooks_cover_all_core_mitre_techniques() -> None:
    for tid in ("T1498", "T1046", "T1190", "T1110", "T1071", "T1021", "T1552"):
        assert tid in PLAYBOOKS
        pb = get_playbook(tid)
        assert pb is not None
        assert len(pb["steps"]) == 3
        assert pb["reference_url"].startswith("https://attack.mitre.org/techniques/")


def test_sqlite_additive_migration_and_dedup_folding(tmp_path: Path) -> None:
    # Simulate a legacy pre-Wave-1 database with an existing row
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            source TEXT NOT NULL DEFAULT 'replay',
            predicted_label TEXT NOT NULL,
            confidence REAL NOT NULL,
            severity TEXT NOT NULL,
            shap_json TEXT NOT NULL,
            report_text TEXT
        )
        """
    )
    conn.execute(
        "INSERT INTO alerts (source, predicted_label, confidence, severity, shap_json, report_text) "
        "VALUES ('hf_space_csv', 'DDoS', 0.91, 'CRITICAL', '[]', 'legacy report')"
    )
    conn.commit()
    conn.close()

    # init_db must add Wave 1 columns without losing the existing row
    init_db(db_path)
    rows = list_alerts(db_path=db_path)
    assert len(rows) == 1
    assert rows[0]["report_text"] == "legacy report"
    assert rows[0]["repeat_count"] == 1

    # Inserting same tuple inside 5-min window folds into row #1
    folded = insert_alert(
        predicted_label="DDoS",
        confidence=0.97,
        severity="CRITICAL",
        shap_reasons=[{"feature": "Flow Bytes/s", "shap_value": 1.1}],
        source="hf_space_csv",
        evidence_score=70,
        pipeline_trace=[{"step": "ml_score", "status": "COMPLETED", "detail": "DDoS"}],
        db_path=db_path,
    )
    assert folded["deduplicated"] is True
    assert folded["id"] == rows[0]["id"]
    assert folded["repeat_count"] == 2
    assert folded["confidence"] == pytest.approx(0.97)
    assert folded["report_text"] == "legacy report"  # never overwritten with None
    assert folded["evidence_score"] == 70


def test_api_verdict_trace_and_measured_fpr(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rng = np.random.default_rng(3)
    benign = rng.normal(loc=[10.0, 2.0, 100.0], scale=0.4, size=(20, 3))
    ddos = rng.normal(loc=[1.0, 50.0, 5000.0], scale=0.4, size=(20, 3))
    portscan = rng.normal(loc=[5.0, 8.0, 800.0], scale=0.4, size=(20, 3))
    X = np.vstack([benign, ddos, portscan]).astype(np.float32)
    labels = ["BENIGN"] * 20 + ["DDoS"] * 20 + ["PortScan"] * 20
    df = pd.DataFrame(X, columns=["Flow Duration", "Total Fwd Packets", "Flow Bytes/s"])
    df["Label"] = labels
    schema = fit_schema(df)
    schema_path = tmp_path / "schema.json"
    save_schema(schema, schema_path)
    cls = ["BENIGN", "DDoS", "PortScan"]
    l2i = {c: i for i, c in enumerate(cls)}
    y = np.array([l2i[l] for l in labels], dtype=np.int32)
    model = RandomForestClassifier(n_estimators=10, max_depth=4, random_state=1)
    model.fit(df[schema["feature_columns"]].to_numpy(dtype=np.float32), y)
    model_path = tmp_path / "model.joblib"
    joblib.dump(model, model_path)
    meta_path = tmp_path / "meta.json"
    meta_path.write_text(
        json.dumps({"model_name": "rf", "id_to_label": {str(i): c for i, c in enumerate(cls)}, "benign_id": 0}),
        encoding="utf-8",
    )

    monkeypatch.setenv("IDS_MODEL_PATH", str(model_path))
    monkeypatch.setenv("IDS_SCHEMA_PATH", str(schema_path))
    monkeypatch.setenv("IDS_METADATA_PATH", str(meta_path))
    monkeypatch.setenv("IDS_DB_PATH", str(tmp_path / "alerts.db"))

    with TestClient(create_app()) as tc:
        p1 = tc.post("/predict", json={"features": {"Flow Duration": 1.0, "Total Fwd Packets": 50.0, "Flow Bytes/s": 5000.0}}).json()
        p2 = tc.post("/predict", json={"features": {"Flow Duration": 5.0, "Total Fwd Packets": 8.0, "Flow Bytes/s": 800.0}}).json()
        assert p1["playbook"]["technique_id"] == "T1498"
        assert p1["evidence_score"] == 70
        assert p1["low_evidence_warning"] is False
        assert any(s["step"] == "mitre_playbook" for s in p1["pipeline_trace"])

        # Burst fold on duplicate DDoS
        p1_dup = tc.post("/predict", json={"features": {"Flow Duration": 1.0, "Total Fwd Packets": 50.0, "Flow Bytes/s": 5000.0}}).json()
        assert p1_dup["deduplicated"] is True
        assert p1_dup["repeat_count"] == 2
        assert p1_dup["alert_id"] == p1["alert_id"]

        # Record 1 TP + 1 FP -> measured_fpr == 0.5
        v1 = tc.post(f"/alerts/{p1['alert_id']}/verdict", json={"verdict": "confirmed_tp", "note": "Verified flood"})
        assert v1.status_code == 200
        assert v1.json()["analyst_verdict"] == "confirmed_tp"
        v2 = tc.post(f"/alerts/{p2['alert_id']}/verdict", json={"verdict": "false_positive", "note": "Authorized scan"})
        assert v2.status_code == 200

        # Invalid verdict -> 422
        assert tc.post(f"/alerts/{p1['alert_id']}/verdict", json={"verdict": "invalid"}).status_code == 422

        st = tc.get("/stats").json()
        assert st["total_alerts"] == 2
        assert st["measured_fpr"] == pytest.approx(0.5)
        assert st["verdict_counts"] == {"confirmed_tp": 1, "false_positive": 1}
        assert st["mean_triage_seconds"] is not None
