"""Hugging Face Spaces Gradio app for CLOUD-IDS (Phase 8).

Design rules:
- Runs CPU-only tree-model + SHAP inference (OUTSIDE @spaces.GPU) so the
  5-minute/day free ZeroGPU quota is never consumed.
- Optionally enriches flagged alerts with MITRE ATT&CK metadata and grounded
  Gemini REST API incident reports when GEMINI_API_KEY is configured in Space Secrets.
- Never persists SQLite/files locally (ephemeral disk wipes on restart/sleep).
- Writes flagged alerts (and optional report_text) to Cloudflare D1 over HTTPS
  port 443 using parameterized SQL.
"""

from __future__ import annotations

import json
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import gradio as gr
import joblib
import matplotlib
import numpy as np
import pandas as pd

matplotlib.use("Agg")
from matplotlib.figure import Figure  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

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

from api.d1_client import find_recent_alert_d1, insert_alert_d1, is_d1_configured  # noqa: E402
from api.gemini_reporter import (  # noqa: E402
    generate_gemini_report,
    get_max_batch_reports,
    is_gemini_configured,
)
from api.severity import classify_severity  # noqa: E402
from src.explain import create_explainer, explain_predictions  # noqa: E402
from src.mitre import map_label_to_mitre  # noqa: E402
from src.playbooks import get_playbook  # noqa: E402
from src.preprocess import assess_feature_completeness, load_schema, transform_features  # noqa: E402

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


def _score_dataframe(
    df: pd.DataFrame,
    *,
    source: str,
    top_k: int = 5,
    max_llm_reports: int = 0,
    llm_severities: frozenset[str] | None = None,
) -> list[dict[str, Any]]:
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

    gemini_ready = is_gemini_configured()
    reports_generated = 0
    results: list[dict[str, Any]] = []
    for row_idx, (cls_id_np, proba_row, shap_reasons) in enumerate(zip(pred_ids, probas, explanations)):
        raw_row = df.iloc[row_idx].loc[keep_cols].to_dict()
        completeness = assess_feature_completeness(raw_row, RUNTIME["schema"])
        cls_id = int(cls_id_np)
        label = RUNTIME["id_to_label"].get(str(cls_id), f"CLASS_{cls_id}")
        confidence = float(proba_row[cls_id])
        severity = classify_severity(label, confidence)
        is_attack = cls_id != RUNTIME["benign_id"]
        mitre = map_label_to_mitre(label)
        playbook = get_playbook(mitre)

        trace: list[dict[str, Any]] = [
            {
                "step": "validation",
                "status": "COMPLETED" if completeness["sufficient"] else "WARN",
                "detail": f"{completeness['provided_count']}/{completeness['expected_count']} features",
            },
            {"step": "ml_score", "status": "COMPLETED", "detail": f"{label} ({confidence:.2%})"},
            {"step": "shap", "status": "COMPLETED", "detail": f"top {len(shap_reasons)} features"},
            {
                "step": "mitre_playbook",
                "status": "COMPLETED" if playbook else "SKIPPED",
                "detail": playbook["technique_id"] if playbook else "no mapping",
            },
        ]

        report_text: str | None = None
        grounding_passed: bool | None = None
        report_status = "skipped (BENIGN)"
        d1_status = "skipped (BENIGN)"

        if is_attack:
            known_recent_id: int | None = None
            is_burst_duplicate = False
            if is_d1_configured():
                recent = find_recent_alert_d1(
                    predicted_label=label,
                    severity=severity,
                    source=source,
                )
                if recent["ok"] and recent["alert_id"] is not None:
                    known_recent_id = int(recent["alert_id"])
                    is_burst_duplicate = True

            if is_burst_duplicate:
                report_status = "skipped (burst duplicate)"
                trace.append({"step": "llm_report", "status": "SKIPPED", "detail": "burst duplicate"})
            elif not gemini_ready:
                report_status = "skipped (off)"
                trace.append({"step": "llm_report", "status": "SKIPPED", "detail": "not configured"})
            elif llm_severities is not None and severity not in llm_severities:
                report_status = f"skipped ({severity})"
                trace.append({"step": "llm_report", "status": "SKIPPED", "detail": f"severity {severity}"})
            elif max_llm_reports <= 0 or reports_generated >= max_llm_reports:
                report_status = f"skipped (cap {max_llm_reports})"
                trace.append({"step": "llm_report", "status": "SKIPPED", "detail": f"cap {max_llm_reports}"})
            else:
                alert_ctx = {
                    "id": "pending-d1",
                    "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                    "source": source,
                    "predicted_label": label,
                    "confidence": confidence,
                    "severity": severity,
                    "evidence_score": completeness["evidence_score"],
                    "mitre": mitre,
                    "playbook": playbook,
                    "shap": shap_reasons,
                }
                gem = generate_gemini_report(alert_ctx)
                if gem["ok"]:
                    reports_generated += 1
                    report_text = gem["report_text"]
                    grounding_passed = gem["grounding_passed"]
                    report_status = "generated" if grounding_passed else "generated (review)"
                    trace.append(
                        {
                            "step": "llm_report",
                            "status": "COMPLETED",
                            "detail": "grounded" if grounding_passed else "review warnings",
                        }
                    )
                else:
                    report_status = f"error: {gem['error']}"
                    trace.append({"step": "llm_report", "status": "FAILED", "detail": str(gem["error"])[:80]})

            if is_d1_configured():
                trace.append({"step": "d1_write", "status": "COMPLETED", "detail": "pending"})
            else:
                trace.append({"step": "d1_write", "status": "SKIPPED", "detail": "not configured"})

            d1_res = insert_alert_d1(
                predicted_label=label,
                confidence=confidence,
                severity=severity,
                shap_reasons=shap_reasons,
                source=source,
                report_text=report_text,
                evidence_score=completeness["evidence_score"],
                pipeline_trace=trace,
                known_recent_id=known_recent_id,
            )
            if d1_res["ok"]:
                if d1_res.get("folded"):
                    d1_status = "folded (burst)"
                    trace[-1] = {"step": "d1_write", "status": "COMPLETED", "detail": "folded into burst"}
                else:
                    d1_status = "saved (new)"
                    trace[-1] = {"step": "d1_write", "status": "COMPLETED", "detail": "inserted"}
            elif d1_res["skipped"]:
                d1_status = "skipped"
                trace[-1] = {"step": "d1_write", "status": "SKIPPED", "detail": "not configured"}
            else:
                d1_status = f"error: {d1_res['error']}"
                trace[-1] = {"step": "d1_write", "status": "FAILED", "detail": str(d1_res["error"])[:80]}

        results.append(
            {
                "predicted_label": label,
                "is_attack": is_attack,
                "confidence": round(confidence, 4),
                "severity": severity,
                "evidence_score": completeness["evidence_score"],
                "mitre": mitre,
                "playbook": playbook,
                "report_status": report_status,
                "grounding_passed": grounding_passed,
                "report_text": report_text,
                "d1_status": d1_status,
                "pipeline_trace": trace,
                "shap": shap_reasons,
            }
        )
    return results


def _build_shap_plot(shap_items: list[dict[str, Any]], label: str, severity: str) -> Figure | None:
    """Create a thread-safe horizontal bar chart for top SHAP feature attributions."""
    if not shap_items:
        return None
    items = list(reversed(shap_items))
    features = [str(item.get("feature", "unknown")) for item in items]
    values = [float(item.get("shap_value", 0.0)) for item in items]
    colors = [
        "#dc2626" if item.get("risk_effect") == "increases_risk" else "#16a34a"
        for item in items
    ]
    abs_vals = [abs(v) for v in values]
    max_abs = max(abs_vals) if abs_vals else 1.0
    if max_abs <= 0:
        max_abs = 1.0

    fig = Figure(figsize=(7.2, max(2.9, 0.52 * len(items) + 1.2)), dpi=115, facecolor="#ffffff")
    ax = fig.add_subplot(111)
    ax.set_facecolor("#ffffff")
    y_pos = np.arange(len(items))
    bars = ax.barh(y_pos, abs_vals, color=colors, height=0.62, edgecolor="none")

    ax.set_yticks(y_pos)
    ax.set_yticklabels(features, fontsize=9, color="#0f172a")
    ax.set_xlabel("|SHAP value| (impact on predicted class)", fontsize=9, color="#334155")
    ax.set_title(f"SHAP Impact — {label} ({severity})", fontsize=10.5, fontweight="bold", color="#0f172a", pad=10)
    ax.set_xlim(0, max_abs * 1.26)
    ax.grid(axis="x", linestyle="--", linewidth=0.6, alpha=0.4, color="#94a3b8")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#cbd5e1")
    ax.spines["bottom"].set_color("#cbd5e1")
    ax.tick_params(axis="x", colors="#475569", labelsize=8.5)

    for bar, raw_v in zip(bars, values):
        sign = "+" if raw_v >= 0 else ""
        ax.text(
            bar.get_width() + max_abs * 0.02,
            bar.get_y() + bar.get_height() / 2,
            f"{sign}{raw_v:.3f}",
            va="center",
            ha="left",
            fontsize=8.2,
            color="#334155",
            fontweight="semibold",
        )

    ax.legend(
        handles=[
            Patch(facecolor="#dc2626", label="Increases risk"),
            Patch(facecolor="#16a34a", label="Decreases risk"),
        ],
        loc="lower right",
        frameon=False,
        fontsize=8,
    )
    fig.tight_layout()
    return fig


def _build_severity_plot(results: list[dict[str, Any]]) -> Figure | None:
    """Create a bar chart summarizing flow counts by severity level."""
    if not results:
        return None
    counts = Counter(str(r.get("severity", "INFO")).upper() for r in results)
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    labels = [sev for sev in order if counts.get(sev, 0) > 0]
    if not labels:
        return None
    vals = [counts[sev] for sev in labels]
    palette = {
        "CRITICAL": "#dc2626",
        "HIGH": "#ea580c",
        "MEDIUM": "#d97706",
        "LOW": "#2563eb",
        "INFO": "#16a34a",
    }
    colors = [palette.get(sev, "#64748b") for sev in labels]

    fig = Figure(figsize=(5.4, 3.2), dpi=115, facecolor="#ffffff")
    ax = fig.add_subplot(111)
    ax.set_facecolor("#ffffff")
    bars = ax.bar(labels, vals, color=colors, width=0.58)
    ax.set_title("Flows by Severity", fontsize=10.5, fontweight="bold", color="#0f172a", pad=10)
    ax.set_ylabel("Count", fontsize=9, color="#334155")
    ax.set_ylim(0, max(vals) * 1.22)
    ax.yaxis.get_major_locator().set_params(integer=True)
    ax.grid(axis="y", linestyle="--", linewidth=0.6, alpha=0.4, color="#94a3b8")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#cbd5e1")
    ax.spines["bottom"].set_color("#cbd5e1")
    ax.tick_params(colors="#334155", labelsize=8.5)

    for bar, v in zip(bars, vals):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + max(vals) * 0.03,
            str(v),
            ha="center",
            va="bottom",
            fontsize=8.8,
            fontweight="bold",
            color="#0f172a",
        )

    fig.tight_layout()
    return fig


def _build_attack_plot(results: list[dict[str, Any]], top_n: int = 10) -> Figure | None:
    """Create a horizontal bar chart of the top detected attack families."""
    if not results:
        return None
    attacks = Counter(str(r.get("predicted_label", "UNKNOWN")) for r in results if r.get("is_attack"))
    fig = Figure(figsize=(6.4, max(3.2, 0.38 * min(len(attacks), top_n) + 1.2)), dpi=115, facecolor="#ffffff")
    ax = fig.add_subplot(111)
    ax.set_facecolor("#ffffff")

    if not attacks:
        ax.text(0.5, 0.5, "No attacks detected\n(all flows BENIGN)", ha="center", va="center", fontsize=10, color="#15803d")
        ax.set_axis_off()
        fig.tight_layout()
        return fig

    top_items = list(reversed(attacks.most_common(top_n)))
    labels = [name for name, _ in top_items]
    vals = [cnt for _, cnt in top_items]
    bars = ax.barh(np.arange(len(labels)), vals, color="#2563eb", height=0.62)
    ax.set_yticks(np.arange(len(labels)))
    ax.set_yticklabels(labels, fontsize=8.5, color="#0f172a")
    ax.set_xlabel("Flagged Flows", fontsize=9, color="#334155")
    ax.set_title(f"Top Attack Families (top {min(len(attacks), top_n)})", fontsize=10.5, fontweight="bold", color="#0f172a", pad=10)
    ax.set_xlim(0, max(vals) * 1.22)
    ax.xaxis.get_major_locator().set_params(integer=True)
    ax.grid(axis="x", linestyle="--", linewidth=0.6, alpha=0.4, color="#94a3b8")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#cbd5e1")
    ax.spines["bottom"].set_color("#cbd5e1")
    ax.tick_params(axis="x", colors="#475569", labelsize=8.5)

    for bar, v in zip(bars, vals):
        ax.text(
            bar.get_width() + max(vals) * 0.02,
            bar.get_y() + bar.get_height() / 2,
            str(v),
            va="center",
            ha="left",
            fontsize=8.3,
            fontweight="semibold",
            color="#334155",
        )

    fig.tight_layout()
    return fig


def _write_json_export(results: list[dict[str, Any]], *, prefix: str = "cloud_ids_scored") -> str:
    """Write scored results to a temp JSON file for Gradio download (JSONBee-ready)."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_path = Path(tempfile.gettempdir()) / f"{prefix}_{ts}.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return str(out_path)


def score_single_json(raw_json: str, top_k: int) -> tuple[str, pd.DataFrame, Figure | None, str]:
    if not RUNTIME["loaded"]:
        return json.dumps({"error": RUNTIME["error"]}, indent=2), pd.DataFrame(), None, ""
    try:
        record = json.loads(raw_json)
        if not isinstance(record, dict):
            raise ValueError("Input JSON must be an object mapping feature names to values.")
    except (ValueError, TypeError) as exc:
        return json.dumps({"error": f"Invalid JSON input: {exc}"}, indent=2), pd.DataFrame(), None, ""

    completeness = assess_feature_completeness(record, RUNTIME["schema"])
    if not completeness["sufficient"]:
        err = {
            "error": (
                f"Insufficient flow features: {completeness['provided_count']}/"
                f"{completeness['expected_count']} valid ({completeness['coverage']:.0%}). "
                "Provide at least 20% of required flow features or use Batch CSV."
            ),
            "evidence_score": completeness["evidence_score"],
            "missing_sample": completeness["missing_sample"],
        }
        return json.dumps(err, indent=2), pd.DataFrame(), None, "*Input rejected — too few valid flow features.*"

    res = _score_dataframe(
        pd.DataFrame([record]),
        source="hf_space",
        top_k=top_k,
        max_llm_reports=1,
        llm_severities=None,
    )[0]
    shap_df = pd.DataFrame(res["shap"])
    shap_plot = _build_shap_plot(res["shap"], res["predicted_label"], res["severity"])
    summary = {k: v for k, v in res.items() if k not in ("shap", "report_text")}
    if res["report_text"]:
        report_md = res["report_text"]
    else:
        report_md = f"*No AI report ({res['report_status']}).*"
    return json.dumps(summary, indent=2), shap_df, shap_plot, report_md


def score_csv_file(file_obj: Any, top_k: int) -> tuple[str, Figure | None, Figure | None, pd.DataFrame, str | None]:
    if not RUNTIME["loaded"]:
        return RUNTIME["error"], None, None, pd.DataFrame(), None
    if file_obj is None:
        return "Upload a CSV file.", None, None, pd.DataFrame(), None

    try:
        df = pd.read_csv(file_obj.name)
    except Exception as exc:
        return f"Could not read CSV: {exc}", None, None, pd.DataFrame(), None

    if len(df) > MAX_CSV_ROWS:
        df = df.iloc[:MAX_CSV_ROWS].copy()
        cap_note = f" (first {MAX_CSV_ROWS})"
    else:
        cap_note = ""

    keep_cols = [c for c in df.columns if str(c).strip().lower() not in LABEL_COLUMNS_LOWER]
    valid_indices = [
        idx
        for idx in range(len(df))
        if assess_feature_completeness(df.iloc[idx].loc[keep_cols].to_dict(), RUNTIME["schema"])["sufficient"]
    ]
    invalid_skipped = len(df) - len(valid_indices)
    if not valid_indices:
        return (
            f"Rejected CSV — 0/{len(df)} rows had at least 20% valid flow features.",
            None,
            None,
            pd.DataFrame(),
            None,
        )
    df = df.iloc[valid_indices].copy().reset_index(drop=True)

    batch_cap = get_max_batch_reports()
    results = _score_dataframe(
        df,
        source="hf_space_csv",
        top_k=top_k,
        max_llm_reports=batch_cap,
        llm_severities=frozenset({"CRITICAL", "HIGH"}),
    )
    attacks = sum(1 for r in results if r["is_attack"])
    inserted = sum(1 for r in results if r["d1_status"] == "saved (new)")
    folded = sum(1 for r in results if r["d1_status"] == "folded (burst)")
    reports = sum(1 for r in results if r["report_text"])
    sev_plot = _build_severity_plot(results)
    attack_plot = _build_attack_plot(results)
    json_path = _write_json_export(results)
    table = pd.DataFrame(
        [
            {
                "label": r["predicted_label"],
                "confidence": r["confidence"],
                "severity": r["severity"],
                "evidence": f"{r['evidence_score']}/100",
                "mitre": r["mitre"]["technique_id"] if r["mitre"] else "—",
                "report": r["report_status"],
                "storage": r["d1_status"],
                "top_feature": r["shap"][0]["feature"] if r["shap"] else "",
            }
            for r in results
        ]
    )
    inv_note = f" · {invalid_skipped} invalid skipped" if invalid_skipped > 0 else ""
    msg = (
        f"**{len(results)}** scored{cap_note}{inv_note} · **{attacks}** attacks · "
        f"**{inserted}** new alerts, **{folded}** folded · **{reports}** AI reports"
    )
    return msg, sev_plot, attack_plot, table, json_path


def build_interface() -> gr.Blocks:
    d1_badge = "Connected" if is_d1_configured() else "Read-only"
    batch_cap = get_max_batch_reports()
    gemini_badge = f"On (max {batch_cap}/CSV)" if is_gemini_configured() else "Off"
    model_badge = RUNTIME["model_name"] if RUNTIME["loaded"] else "Missing"

    with gr.Blocks(title="CLOUD-IDS") as demo:
        gr.Markdown(
            "# 🛡️ CLOUD-IDS\n"
            f"**Model:** `{model_badge}` | **Alerts:** `{d1_badge}` | **AI Reports:** `{gemini_badge}`"
        )
        if not RUNTIME["loaded"]:
            gr.Markdown(f"> ⚠️ {RUNTIME['error']}")

        with gr.Tab("Single Flow"):
            json_input = gr.Code(
                label="Flow Features (JSON)",
                language="json",
                value='{\n  "Flow Duration": 1000,\n  "Total Fwd Packets": 5,\n  "Flow Bytes/s": 1200.5\n}',
            )
            single_topk = gr.Slider(1, 10, value=5, step=1, label="Top SHAP features")
            single_btn = gr.Button("Score Flow", variant="primary")
            single_out = gr.Code(label="Result", language="json")
            with gr.Row():
                single_plot = gr.Plot(label="SHAP Impact")
                single_shap = gr.Dataframe(label="SHAP Details")
            single_report = gr.Markdown(label="AI Report")
            single_btn.click(
                fn=score_single_json,
                inputs=[json_input, single_topk],
                outputs=[single_out, single_shap, single_plot, single_report],
            )

        with gr.Tab("Batch CSV"):
            csv_input = gr.File(label=f"Upload CSV (max {MAX_CSV_ROWS} rows)", file_types=[".csv"])
            csv_topk = gr.Slider(1, 10, value=3, step=1, label="Top SHAP features")
            csv_btn = gr.Button("Score CSV", variant="primary")
            csv_summary = gr.Markdown()
            with gr.Row():
                csv_sev_plot = gr.Plot(label="Severity")
                csv_attack_plot = gr.Plot(label="Top Attacks")
            csv_json_dl = gr.File(label="Download JSON", interactive=False)
            csv_table = gr.Dataframe(label="Results")
            csv_btn.click(
                fn=score_csv_file,
                inputs=[csv_input, csv_topk],
                outputs=[csv_summary, csv_sev_plot, csv_attack_plot, csv_table, csv_json_dl],
            )

    return demo


demo = build_interface()

if __name__ == "__main__":
    demo.launch()
