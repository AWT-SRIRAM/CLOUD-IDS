"""Hugging Face Spaces Gradio app for CLOUD-IDS (Phase 8).

Design rules:
- Runs strictly in SHAP-only mode (no Ollama).
- Keeps tree-model and SHAP inference on CPU (OUTSIDE @spaces.GPU) so the
  5-minute/day free ZeroGPU quota is never consumed.
- Never persists SQLite/files locally (ephemeral disk wipes on restart/sleep).
- Writes flagged alerts to Cloudflare D1 over HTTPS port 443 using parameterized SQL.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import gradio as gr
import joblib
import numpy as np
import pandas as pd

try:
    import spaces  # type: ignore[import-not-found]
except ImportError:
    spaces = None

if spaces is not None:
    @spaces.GPU(duration=1)
    def _zerogpu_health_probe() -> str:
        """Minimal ZeroGPU-decorated function required at startup on HF ZeroGPU Spaces.

        Real XGBoost and SHAP inference intentionally stays OUTSIDE @spaces.GPU
        so CPU inference never consumes the free 5-minute/day GPU quota.
        """
        return "cpu-inference-active"

APP_DIR = Path(__file__).resolve().parent
REPO_ROOT = APP_DIR.parent

# Prefer standalone synced copies inside hf_space/, falling back to repo root.
if (APP_DIR / "src" / "preprocess.py").exists():
    IMPORT_ROOT = APP_DIR
else:
    IMPORT_ROOT = REPO_ROOT

if str(IMPORT_ROOT) not in sys.path:
    sys.path.insert(0, str(IMPORT_ROOT))

from api.d1_client import insert_alert_d1, is_d1_configured  # noqa: E402
from api.severity import classify_severity  # noqa: E402
from src.explain import create_explainer, explain_predictions  # noqa: E402
from src.preprocess import load_schema, transform_features  # noqa: E402

MODELS_DIR = IMPORT_ROOT / "models"
MAX_CSV_ROWS = 200
LABEL_COLUMNS_LOWER = frozenset({"label", "label_binary", "label_multiclass"})


def _load_runtime() -> dict[str, Any]:
    model_path = MODELS_DIR / "best_model.joblib"
    schema_path = MODELS_DIR / "feature_schema.json"
    meta_path = MODELS_DIR / "model_metadata.json"

    missing = [p.name for p in (model_path, schema_path, meta_path) if not p.exists()]
    if missing:
        return {
            "loaded": False,
            "error": (
                f"Missing artifact(s) in {MODELS_DIR.name}/: {', '.join(missing)}. "
                "Run `python hf_space/sync_shared.py` after Phase 3/4 and upload to this Space."
            ),
        }

    schema = load_schema(schema_path)
    with meta_path.open("r", encoding="utf-8") as fh:
        metadata = json.load(fh)
    model = joblib.load(model_path)
    explainer = create_explainer(model)

    return {
        "loaded": True,
        "error": None,
        "model": model,
        "explainer": explainer,
        "schema": schema,
        "model_name": str(metadata.get("model_name", type(model).__name__)),
        "feature_columns": list(schema["feature_columns"]),
        "id_to_label": {str(k): str(v) for k, v in metadata["id_to_label"].items()},
        "benign_id": int(metadata.get("benign_id", 0)),
    }


RUNTIME = _load_runtime()


def _score_dataframe(df: pd.DataFrame, *, source: str, top_k: int = 5) -> list[dict[str, Any]]:
    keep_cols = [c for c in df.columns if str(c).strip().lower() not in LABEL_COLUMNS_LOWER]
    X = transform_features(df.loc[:, keep_cols], RUNTIME["schema"], strict=False)
    probas = RUNTIME["model"].predict_proba(X.to_numpy(dtype=np.float32, copy=False))
    pred_ids = np.argmax(probas, axis=1)

    explanations = explain_predictions(
        X,
        RUNTIME["model"],
        RUNTIME["feature_columns"],
        RUNTIME["id_to_label"],
        predicted_class_ids=pred_ids,
        top_k=int(top_k),
        explainer=RUNTIME["explainer"],
    )

    results: list[dict[str, Any]] = []
    for cls_id_np, proba_row, shap_reasons in zip(pred_ids, probas, explanations):
        cls_id = int(cls_id_np)
        label = RUNTIME["id_to_label"].get(str(cls_id), f"CLASS_{cls_id}")
        confidence = float(proba_row[cls_id])
        severity = classify_severity(label, confidence)
        is_attack = cls_id != RUNTIME["benign_id"]

        d1_status = "skipped (BENIGN)"
        if is_attack:
            d1_res = insert_alert_d1(
                predicted_label=label,
                confidence=confidence,
                severity=severity,
                shap_reasons=shap_reasons,
                source=source,
            )
            if d1_res["ok"]:
                d1_status = "written to D1"
            elif d1_res["skipped"]:
                d1_status = "skipped (D1 secrets not set)"
            else:
                d1_status = f"error: {d1_res['error']}"

        results.append(
            {
                "predicted_label": label,
                "is_attack": is_attack,
                "confidence": round(confidence, 4),
                "severity": severity,
                "d1_status": d1_status,
                "shap": shap_reasons,
            }
        )
    return results


def score_single_json(raw_json: str, top_k: int) -> tuple[str, pd.DataFrame]:
    if not RUNTIME["loaded"]:
        return json.dumps({"error": RUNTIME["error"]}, indent=2), pd.DataFrame()
    try:
        record = json.loads(raw_json)
        if not isinstance(record, dict):
            raise ValueError("Input JSON must be an object mapping feature names to values.")
    except (ValueError, TypeError) as exc:
        return json.dumps({"error": f"Invalid JSON input: {exc}"}, indent=2), pd.DataFrame()

    res = _score_dataframe(pd.DataFrame([record]), source="hf_space", top_k=top_k)[0]
    shap_df = pd.DataFrame(res["shap"])
    summary = {k: v for k, v in res.items() if k != "shap"}
    return json.dumps(summary, indent=2), shap_df


def score_csv_file(file_obj: Any, top_k: int) -> tuple[str, pd.DataFrame]:
    if not RUNTIME["loaded"]:
        return RUNTIME["error"], pd.DataFrame()
    if file_obj is None:
        return "Upload a CSV file containing network flow features.", pd.DataFrame()

    try:
        df = pd.read_csv(file_obj.name)
    except Exception as exc:
        return f"Could not read CSV: {exc}", pd.DataFrame()

    if len(df) > MAX_CSV_ROWS:
        df = df.iloc[:MAX_CSV_ROWS].copy()
        cap_note = f" (capped to first {MAX_CSV_ROWS} rows for CPU responsiveness)"
    else:
        cap_note = ""

    results = _score_dataframe(df, source="hf_space_csv", top_k=top_k)
    attacks = sum(1 for r in results if r["is_attack"])
    written = sum(1 for r in results if r["d1_status"] == "written to D1")
    table = pd.DataFrame(
        [
            {
                "predicted_label": r["predicted_label"],
                "confidence": r["confidence"],
                "severity": r["severity"],
                "d1_status": r["d1_status"],
                "top_feature": r["shap"][0]["feature"] if r["shap"] else "",
            }
            for r in results
        ]
    )
    msg = (
        f"Scored **{len(results)}** flow(s){cap_note} — "
        f"**{attacks}** attack(s) detected, **{written}** written to Cloudflare D1."
    )
    return msg, table


def build_interface() -> gr.Blocks:
    d1_badge = "Configured (HTTPS port 443)" if is_d1_configured() else "Not configured (read-only demo)"
    model_badge = RUNTIME["model_name"] if RUNTIME["loaded"] else "Model not uploaded yet"

    with gr.Blocks(title="CLOUD-IDS — Online ML + SHAP Engine") as demo:
        gr.Markdown(
            "# 🛡️ CLOUD-IDS — Online ML + SHAP Engine\n"
            "SHAP-only CPU inference (ZeroGPU quota preserved, no Ollama). "
            f"**Model:** `{model_badge}` | **Cloudflare D1:** `{d1_badge}`"
        )
        if not RUNTIME["loaded"]:
            gr.Markdown(f"> ⚠️ {RUNTIME['error']}")

        with gr.Tab("Single Flow JSON"):
            json_input = gr.Code(
                label="Flow Features (JSON object)",
                language="json",
                value='{\n  "Flow Duration": 1000,\n  "Total Fwd Packets": 5,\n  "Flow Bytes/s": 1200.5\n}',
            )
            single_topk = gr.Slider(1, 10, value=5, step=1, label="Top SHAP features")
            single_btn = gr.Button("Score Flow", variant="primary")
            single_out = gr.Code(label="Prediction & D1 Status", language="json")
            single_shap = gr.Dataframe(label="Top SHAP Attributions")
            single_btn.click(
                fn=score_single_json,
                inputs=[json_input, single_topk],
                outputs=[single_out, single_shap],
            )

        with gr.Tab("Batch CSV Upload"):
            csv_input = gr.File(label=f"Upload flow CSV (capped at {MAX_CSV_ROWS} rows)", file_types=[".csv"])
            csv_topk = gr.Slider(1, 10, value=3, step=1, label="Top SHAP features")
            csv_btn = gr.Button("Score CSV", variant="primary")
            csv_summary = gr.Markdown()
            csv_table = gr.Dataframe(label="Scored Flows & D1 Status")
            csv_btn.click(
                fn=score_csv_file,
                inputs=[csv_input, csv_topk],
                outputs=[csv_summary, csv_table],
            )

    return demo


demo = build_interface()

if __name__ == "__main__":
    demo.launch()
