"""Local FastAPI inference and alert persistence service for CLOUD-IDS.

Imports shared preprocessing (src/preprocess.py) and SHAP explainability
(src/explain.py) so training, local API, and Phase 8 Hugging Face Space never drift.
"""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import joblib
import numpy as np
import pandas as pd
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from api.database import (
    DEFAULT_DB_PATH,
    get_alert_by_id,
    get_alert_stats,
    init_db,
    insert_alert,
    list_alerts,
    update_alert_report,
    update_alert_verdict,
)
from api.notifier import is_telegram_configured, notify_high_severity_alert
from api.reporter import (
    OllamaUnavailableError,
    check_report_grounding,
    generate_fallback_report,
    generate_ollama_report,
    get_ollama_config,
)
from api.severity import classify_severity
from src.explain import create_explainer, explain_predictions
from src.mitre import map_label_to_mitre
from src.playbooks import get_playbook
from src.preprocess import assess_feature_completeness, load_schema, transform_features

load_dotenv()

REPO_ROOT = Path(__file__).resolve().parent.parent
MAX_BATCH_SIZE = 500
DEFAULT_TOP_K = 5


@dataclass
class AppState:
    db_path: Path = DEFAULT_DB_PATH
    model_loaded: bool = False
    model_name: str | None = None
    model: Any = None
    explainer: Any = None
    schema: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    feature_columns: list[str] = field(default_factory=list)
    id_to_label: dict[str, str] = field(default_factory=dict)
    benign_id: int = 0
    load_error: str | None = None


def _resolve_path(env_key: str, default: Path) -> Path:
    raw = os.getenv(env_key)
    return Path(raw) if raw else default


def _load_artifacts(state: AppState) -> None:
    model_path = _resolve_path("IDS_MODEL_PATH", REPO_ROOT / "models" / "best_model.joblib")
    schema_path = _resolve_path("IDS_SCHEMA_PATH", REPO_ROOT / "models" / "feature_schema.json")
    metadata_path = _resolve_path("IDS_METADATA_PATH", REPO_ROOT / "models" / "model_metadata.json")

    missing = [str(p) for p in (model_path, schema_path, metadata_path) if not p.exists()]
    if missing:
        state.model_loaded = False
        state.load_error = f"Missing model artifact(s): {', '.join(missing)}"
        return

    try:
        schema = load_schema(schema_path)
        with metadata_path.open("r", encoding="utf-8") as fh:
            metadata = json.load(fh)
        model = joblib.load(model_path)
        explainer = create_explainer(model)

        state.schema = schema
        state.metadata = metadata
        state.model = model
        state.explainer = explainer
        state.model_name = str(metadata.get("model_name", type(model).__name__))
        state.feature_columns = list(schema["feature_columns"])
        state.id_to_label = {str(k): str(v) for k, v in metadata["id_to_label"].items()}
        state.benign_id = int(metadata.get("benign_id", 0))
        state.model_loaded = True
        state.load_error = None
    except Exception as exc:  # pragma: no cover - defensive startup guard
        state.model_loaded = False
        state.load_error = f"Failed to load model artifacts: {exc}"


# --- Request / Response Schemas ---


class PredictRequest(BaseModel):
    # dict[str, Any] intentionally allows None, "", "NaN", "Infinity" so
    # src.preprocess.transform_features() handles serving-safe median imputation.
    features: dict[str, Any]
    source: str = Field(default="api", max_length=64)
    top_k: int = Field(default=DEFAULT_TOP_K, ge=1, le=20)
    store_benign: bool = Field(default=False)


class BatchPredictRequest(BaseModel):
    flows: list[dict[str, Any]] = Field(min_length=1, max_length=MAX_BATCH_SIZE)
    source: str = Field(default="replay", max_length=64)
    top_k: int = Field(default=DEFAULT_TOP_K, ge=1, le=20)
    store_benign: bool = Field(default=False)


class VerdictRequest(BaseModel):
    verdict: Literal["confirmed_tp", "false_positive", "needs_review"]
    note: str = Field(default="", max_length=500)


# --- App Factory ---


def create_app() -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db_path = _resolve_path("IDS_DB_PATH", DEFAULT_DB_PATH)
        init_db(db_path)
        state = AppState(db_path=db_path)
        _load_artifacts(state)
        app.state.ids = state
        yield

    app = FastAPI(
        title="CLOUD-IDS API",
        description="Local FastAPI scoring, SHAP explainability, and SQLite alert service.",
        version="0.1.0",
        lifespan=lifespan,
    )

    cors_origins_raw = os.getenv("IDS_CORS_ORIGINS", "*")
    cors_origins = [o.strip() for o in cors_origins_raw.split(",") if o.strip()]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def _require_model(app_instance: FastAPI) -> AppState:
        state: AppState = app_instance.state.ids
        if not state.model_loaded:
            raise HTTPException(
                status_code=503,
                detail=state.load_error or "Model artifacts are not loaded.",
            )
        return state

    def _score_rows(
        state: AppState,
        rows: list[dict[str, Any]],
        *,
        source: str,
        top_k: int,
        store_benign: bool,
    ) -> list[dict[str, Any]]:
        raw_df = pd.DataFrame(rows)
        X = transform_features(raw_df, state.schema, strict=False)
        probas = state.model.predict_proba(X.to_numpy(dtype=np.float32, copy=False))
        pred_ids = np.argmax(probas, axis=1)

        explanations = explain_predictions(
            X,
            state.model,
            state.feature_columns,
            state.id_to_label,
            predicted_class_ids=pred_ids,
            top_k=top_k,
            explainer=state.explainer,
        )

        results: list[dict[str, Any]] = []
        for idx, (raw_row, cls_id_np, proba_row, shap_reasons) in enumerate(
            zip(rows, pred_ids, probas, explanations)
        ):
            completeness = assess_feature_completeness(raw_row, state.schema)
            cls_id = int(cls_id_np)
            predicted_label = state.id_to_label.get(str(cls_id), f"CLASS_{cls_id}")
            confidence = float(proba_row[cls_id])
            is_attack = cls_id != state.benign_id
            severity = classify_severity(predicted_label, confidence)
            mitre = map_label_to_mitre(predicted_label)
            playbook = get_playbook(mitre)
            low_evidence = not completeness["sufficient"]
            input_warning = (
                f"Only {completeness['provided_count']}/{completeness['expected_count']} "
                f"({completeness['coverage']:.0%}) valid features provided."
                if low_evidence
                else None
            )

            trace: list[dict[str, Any]] = [
                {
                    "step": "validation",
                    "status": "COMPLETED" if not low_evidence else "WARN",
                    "detail": (
                        f"{completeness['provided_count']}/{completeness['expected_count']} features"
                    ),
                },
                {"step": "ml_score", "status": "COMPLETED", "detail": f"{predicted_label} ({confidence:.2%})"},
                {"step": "shap", "status": "COMPLETED", "detail": f"top {len(shap_reasons)} features"},
                {
                    "step": "mitre_playbook",
                    "status": "COMPLETED" if playbook else "SKIPPED",
                    "detail": playbook["technique_id"] if playbook else "no mapping",
                },
                {"step": "llm_report", "status": "SKIPPED", "detail": "on-demand only"},
            ]

            alert_id: int | None = None
            deduplicated = False
            repeat_count = 1
            if is_attack or store_benign:
                notified = False
                if is_attack and is_telegram_configured():
                    trace.append({"step": "notify", "status": "COMPLETED", "detail": "telegram"})
                    notified = True
                else:
                    trace.append({"step": "notify", "status": "SKIPPED", "detail": "not configured"})
                trace.append({"step": "db_write", "status": "COMPLETED", "detail": "sqlite"})
                stored = insert_alert(
                    predicted_label=predicted_label,
                    confidence=confidence,
                    severity=severity,
                    shap_reasons=shap_reasons,
                    source=source,
                    evidence_score=completeness["evidence_score"],
                    pipeline_trace=trace,
                    db_path=state.db_path,
                )
                alert_id = int(stored["id"])
                deduplicated = bool(stored.get("deduplicated", False))
                repeat_count = int(stored.get("repeat_count", 1))
                if notified:
                    notify_high_severity_alert({**stored, "mitre": mitre})

            results.append(
                {
                    "index": idx,
                    "predicted_label": predicted_label,
                    "is_attack": is_attack,
                    "confidence": round(confidence, 6),
                    "severity": severity,
                    "mitre": mitre,
                    "playbook": playbook,
                    "evidence_score": completeness["evidence_score"],
                    "low_evidence_warning": low_evidence,
                    "input_warning": input_warning,
                    "alert_id": alert_id,
                    "persisted": alert_id is not None,
                    "deduplicated": deduplicated,
                    "repeat_count": repeat_count,
                    "pipeline_trace": trace,
                    "shap": shap_reasons,
                }
            )
        return results

    @app.get("/health")
    def health() -> dict[str, Any]:
        state: AppState = app.state.ids
        return {
            "status": "ok" if state.model_loaded else "degraded",
            "model_loaded": state.model_loaded,
            "model_name": state.model_name,
            "db_ready": state.db_path.exists(),
            "num_features": len(state.feature_columns),
            "classes": [state.id_to_label[k] for k in sorted(state.id_to_label, key=int)],
            "error": state.load_error,
        }

    @app.post("/predict")
    def predict(payload: PredictRequest) -> dict[str, Any]:
        state = _require_model(app)
        results = _score_rows(
            state,
            [payload.features],
            source=payload.source,
            top_k=payload.top_k,
            store_benign=payload.store_benign,
        )
        return results[0]

    @app.post("/predict/batch")
    def predict_batch(payload: BatchPredictRequest) -> dict[str, Any]:
        state = _require_model(app)
        results = _score_rows(
            state,
            payload.flows,
            source=payload.source,
            top_k=payload.top_k,
            store_benign=payload.store_benign,
        )
        persisted_count = sum(1 for r in results if r["persisted"])
        attack_count = sum(1 for r in results if r["is_attack"])
        return {
            "total": len(results),
            "attack_count": attack_count,
            "persisted_alerts": persisted_count,
            "predictions": results,
        }

    @app.get("/alerts")
    def get_alerts(
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        severity: str | None = Query(default=None),
        has_report: bool = Query(default=False),
    ) -> dict[str, Any]:
        state: AppState = app.state.ids
        alerts = list_alerts(
            limit=limit,
            offset=offset,
            severity=severity,
            has_report=has_report,
            db_path=state.db_path,
        )
        for alert in alerts:
            mitre = map_label_to_mitre(str(alert.get("predicted_label", "")))
            alert["mitre"] = mitre
            alert["playbook"] = get_playbook(mitre)
        return {"count": len(alerts), "alerts": alerts}

    @app.get("/alerts/{alert_id}")
    def get_alert(alert_id: int) -> dict[str, Any]:
        state: AppState = app.state.ids
        alert = get_alert_by_id(alert_id, db_path=state.db_path)
        if alert is None:
            raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")
        mitre = map_label_to_mitre(str(alert.get("predicted_label", "")))
        alert["mitre"] = mitre
        alert["playbook"] = get_playbook(mitre)
        return alert

    @app.post("/alerts/{alert_id}/verdict")
    def set_alert_verdict(alert_id: int, payload: VerdictRequest) -> dict[str, Any]:
        state: AppState = app.state.ids
        updated = update_alert_verdict(
            alert_id,
            payload.verdict,
            payload.note,
            db_path=state.db_path,
        )
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")
        return updated

    @app.post("/alerts/{alert_id}/report")
    def create_alert_report(
        alert_id: int,
        force: bool = Query(default=False),
        use_fallback: bool = Query(default=False),
    ) -> dict[str, Any]:
        state: AppState = app.state.ids
        alert = get_alert_by_id(alert_id, db_path=state.db_path)
        if alert is None:
            raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")
        mitre = map_label_to_mitre(str(alert.get("predicted_label", "")))
        alert["mitre"] = mitre
        alert["playbook"] = get_playbook(mitre)

        existing = alert.get("report_text")
        if existing and not force:
            grounding = check_report_grounding(existing, alert)
            return {
                "alert_id": int(alert_id),
                "report_text": existing,
                "generator": "cached",
                "cached": True,
                **grounding,
            }

        _, ollama_model, _ = get_ollama_config()
        if use_fallback:
            report_text = generate_fallback_report(alert)
            generator = "deterministic_fallback"
        else:
            try:
                report_text = generate_ollama_report(alert)
                generator = f"ollama:{ollama_model}"
            except OllamaUnavailableError as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc

        update_alert_report(alert_id, report_text, db_path=state.db_path)
        grounding = check_report_grounding(report_text, alert)
        return {
            "alert_id": int(alert_id),
            "report_text": report_text,
            "generator": generator,
            "cached": False,
            **grounding,
        }

    @app.get("/stats")
    def stats() -> dict[str, Any]:
        state: AppState = app.state.ids
        return get_alert_stats(db_path=state.db_path)

    return app


app = create_app()
