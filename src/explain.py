"""Shared SHAP explainability helpers for CLOUD-IDS.

Used by:
- notebooks/03_shap_analysis.ipynb (Phase 4 verification & summary artifact)
- api/main.py (Phase 5 local FastAPI serving)
- hf_space/app.py (Phase 8 Hugging Face Gradio Space — CPU only)

Initialize `TreeExplainer` once at startup via `create_explainer(model)` and pass
it into `explain_predictions(..., explainer=explainer)` to avoid per-request overhead.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import shap


def create_explainer(model: Any) -> shap.TreeExplainer:
    """Build a CPU-safe SHAP TreeExplainer once at startup."""
    return shap.TreeExplainer(model)


def _to_numpy_float32(X: pd.DataFrame | np.ndarray, feature_columns: Sequence[str]) -> np.ndarray:
    """Convert feature matrix to contiguous float32 ndarray matching feature_columns."""
    if isinstance(X, pd.DataFrame):
        arr = X.reindex(columns=list(feature_columns)).to_numpy(dtype=np.float32, copy=False)
    else:
        arr = np.asarray(X, dtype=np.float32)
    if arr.ndim == 1:
        arr = arr.reshape(1, -1)
    return arr


def _lookup_label(id_to_label: Mapping[int | str, str], class_id: int) -> str:
    """Look up class label accepting either int or str JSON keys."""
    if class_id in id_to_label:
        return str(id_to_label[class_id])
    if str(class_id) in id_to_label:
        return str(id_to_label[str(class_id)])
    return f"CLASS_{class_id}"


def extract_class_shap_values(
    shap_values: Any,
    class_idx: int,
    row_idx: int,
    n_features: int,
) -> np.ndarray:
    """Extract 1D SHAP attribution vector (length n_features) for (row_idx, class_idx).

    Handles all common SHAP return layouts:
    - list[np.ndarray]: older SHAP multiclass -> list of (n_rows, n_features)
    - 3D np.ndarray: newer SHAP multiclass -> (n_rows, n_features, n_classes)
    - 2D np.ndarray: binary/single-output -> (n_rows, n_features)
    """
    if isinstance(shap_values, list):
        vec = np.asarray(shap_values[class_idx][row_idx], dtype=np.float64)
    else:
        arr = np.asarray(shap_values, dtype=np.float64)
        if arr.ndim == 3:
            vec = arr[row_idx, :, class_idx]
        elif arr.ndim == 2:
            vec = arr[row_idx, :]
        else:
            raise ValueError(f"Unsupported SHAP output shape: {arr.shape}")

    if vec.shape[0] != n_features:
        raise ValueError(f"Expected {n_features} SHAP values, got {vec.shape[0]}")
    return vec


def _direction_fields(shap_val: float, predicted_label: str) -> tuple[str, str]:
    """Return unambiguous (direction, risk_effect) strings for a single feature attribution.

    In multiclass SHAP, positive values push TOWARD the predicted class:
    - If predicted_label == 'BENIGN', pushing toward BENIGN lowers intrusion risk.
    - If predicted_label is an attack class, pushing toward it raises intrusion risk.
    """
    supports = shap_val >= 0.0
    direction = "supports_prediction" if supports else "opposes_prediction"
    is_benign = predicted_label.strip().upper() == "BENIGN"
    if is_benign:
        risk_effect = "decreases_risk" if supports else "increases_risk"
    else:
        risk_effect = "increases_risk" if supports else "decreases_risk"
    return direction, risk_effect


def explain_predictions(
    X: pd.DataFrame | np.ndarray,
    model: Any,
    feature_columns: Sequence[str],
    id_to_label: Mapping[int | str, str],
    predicted_class_ids: Sequence[int] | np.ndarray | None = None,
    top_k: int = 5,
    explainer: shap.TreeExplainer | None = None,
) -> list[list[dict[str, Any]]]:
    """Return JSON-serializable top-k SHAP attributions for each row in X.

    Pass a pre-built `explainer` from `create_explainer(model)` in serving paths
    to avoid re-initializing `TreeExplainer` per request.
    """
    feat_list = list(feature_columns)
    X_arr = _to_numpy_float32(X, feat_list)
    n_rows, n_features = X_arr.shape
    if n_rows == 0:
        return []

    if predicted_class_ids is None:
        pred_ids = np.asarray(model.predict(X_arr), dtype=int)
    else:
        pred_ids = np.asarray(predicted_class_ids, dtype=int)

    active_explainer = explainer if explainer is not None else create_explainer(model)
    raw_shap = active_explainer.shap_values(X_arr)

    k = max(1, min(int(top_k), n_features))
    explanations: list[list[dict[str, Any]]] = []

    for row_idx in range(n_rows):
        cls_id = int(pred_ids[row_idx])
        cls_label = _lookup_label(id_to_label, cls_id)
        vec = extract_class_shap_values(raw_shap, cls_id, row_idx, n_features)
        top_indices = np.argsort(np.abs(vec))[::-1][:k]

        reasons: list[dict[str, Any]] = []
        for f_idx in top_indices:
            sv = float(vec[f_idx])
            direction, risk_effect = _direction_fields(sv, cls_label)
            reasons.append(
                {
                    "feature": feat_list[f_idx],
                    "value": float(X_arr[row_idx, f_idx]),
                    "shap_value": round(sv, 6),
                    "direction": direction,
                    "risk_effect": risk_effect,
                }
            )
        explanations.append(reasons)

    return explanations


def compute_global_shap_summary(
    X: pd.DataFrame | np.ndarray,
    model: Any,
    feature_columns: Sequence[str],
    id_to_label: Mapping[int | str, str],
    y_true: Sequence[int] | np.ndarray | None = None,
    top_n: int = 20,
    top_per_class: int = 5,
    explainer: shap.TreeExplainer | None = None,
) -> dict[str, Any]:
    """Compute global and per-class mean |SHAP| importances for sanity checks."""
    feat_list = list(feature_columns)
    X_arr = _to_numpy_float32(X, feat_list)
    n_rows, n_features = X_arr.shape

    active_explainer = explainer if explainer is not None else create_explainer(model)
    raw_shap = active_explainer.shap_values(X_arr)

    if isinstance(raw_shap, list):
        # Stack to (n_rows, n_features, n_classes)
        shap_3d = np.stack([np.asarray(m, dtype=np.float64) for m in raw_shap], axis=-1)
    else:
        arr = np.asarray(raw_shap, dtype=np.float64)
        shap_3d = arr[:, :, np.newaxis] if arr.ndim == 2 else arr

    n_classes = shap_3d.shape[2]
    # Global mean absolute SHAP across rows and classes
    global_mean_abs = np.mean(np.abs(shap_3d), axis=(0, 2))
    top_idx = np.argsort(global_mean_abs)[::-1][: min(top_n, n_features)]
    global_features = [
        {"feature": feat_list[i], "mean_abs_shap": round(float(global_mean_abs[i]), 6)}
        for i in top_idx
    ]

    per_class: dict[str, list[dict[str, Any]]] = {}
    y_arr = np.asarray(y_true, dtype=int) if y_true is not None else None
    for cls_id in range(n_classes):
        cls_label = _lookup_label(id_to_label, cls_id)
        if y_arr is not None:
            mask = y_arr == cls_id
            if not np.any(mask):
                continue
            cls_mat = shap_3d[mask, :, cls_id]
        else:
            cls_mat = shap_3d[:, :, cls_id]
        mean_abs = np.mean(np.abs(cls_mat), axis=0)
        cls_top = np.argsort(mean_abs)[::-1][: min(top_per_class, n_features)]
        per_class[cls_label] = [
            {"feature": feat_list[i], "mean_abs_shap": round(float(mean_abs[i]), 6)}
            for i in cls_top
        ]

    return {
        "sample_rows": int(n_rows),
        "num_features": int(n_features),
        "global_top_features": global_features,
        "per_class_top_features": per_class,
    }


def save_shap_summary(summary: dict[str, Any], path: str | Path) -> Path:
    """Save SHAP summary JSON artifact to disk."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    return out_path
