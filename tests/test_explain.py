"""Unit tests for shared SHAP explainability module (src/explain.py)."""

from __future__ import annotations

import json

import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier

from src.explain import (
    _direction_fields,
    compute_global_shap_summary,
    create_explainer,
    explain_predictions,
    extract_class_shap_values,
)


def _train_tiny_rf() -> tuple[RandomForestClassifier, pd.DataFrame, np.ndarray, list[str], dict[str, str]]:
    rng = np.random.default_rng(42)
    feature_cols = ["pkt_rate", "flow_dur", "syn_count", "byte_ratio"]
    X0 = rng.normal(loc=[1.0, 5.0, 0.0, 1.0], scale=0.3, size=(20, 4))
    X1 = rng.normal(loc=[8.0, 1.0, 5.0, 6.0], scale=0.3, size=(20, 4))
    X2 = rng.normal(loc=[3.0, 9.0, 2.0, 0.2], scale=0.3, size=(20, 4))
    X = pd.DataFrame(np.vstack([X0, X1, X2]).astype(np.float32), columns=feature_cols)
    y = np.array([0] * 20 + [1] * 20 + [2] * 20, dtype=np.int32)
    id_to_label = {"0": "BENIGN", "1": "DDoS", "2": "PortScan"}
    model = RandomForestClassifier(n_estimators=15, max_depth=4, random_state=42)
    model.fit(X.to_numpy(), y)
    return model, X, y, feature_cols, id_to_label


def test_direction_fields_benign_vs_attack() -> None:
    # For BENIGN, supporting prediction lowers risk
    assert _direction_fields(0.42, "BENIGN") == ("supports_prediction", "decreases_risk")
    assert _direction_fields(-0.15, "BENIGN") == ("opposes_prediction", "increases_risk")
    # For attacks, supporting prediction raises risk
    assert _direction_fields(0.42, "DDoS") == ("supports_prediction", "increases_risk")
    assert _direction_fields(-0.15, "PortScan") == ("opposes_prediction", "decreases_risk")


def test_extract_class_shap_values_all_layouts() -> None:
    # Older list-of-arrays layout: list of (n_rows, n_features)
    list_layout = [np.array([[1.0, 2.0], [3.0, 4.0]]), np.array([[5.0, 6.0], [7.0, 8.0]])]
    np.testing.assert_allclose(extract_class_shap_values(list_layout, 1, 0, 2), [5.0, 6.0])

    # Newer 3D ndarray layout: (n_rows, n_features, n_classes)
    arr_3d = np.zeros((2, 2, 2))
    arr_3d[1, :, 0] = [9.0, 10.0]
    np.testing.assert_allclose(extract_class_shap_values(arr_3d, 0, 1, 2), [9.0, 10.0])

    # 2D binary layout: (n_rows, n_features)
    arr_2d = np.array([[0.1, -0.2]])
    np.testing.assert_allclose(extract_class_shap_values(arr_2d, 0, 0, 2), [0.1, -0.2])


def test_explain_predictions_reuses_explainer_and_is_json_serializable() -> None:
    model, X, y, feature_cols, id_to_label = _train_tiny_rf()
    explainer = create_explainer(model)

    sample = X.iloc[[0, 25, 45]]
    preds = [0, 1, 2]
    results = explain_predictions(
        sample,
        model,
        feature_cols,
        id_to_label,
        predicted_class_ids=preds,
        top_k=3,
        explainer=explainer,
    )

    assert len(results) == 3
    for row_reasons, cls_id in zip(results, preds):
        assert len(row_reasons) == 3
        for item in row_reasons:
            assert set(item.keys()) == {"feature", "value", "shap_value", "direction", "risk_effect"}
            assert item["direction"] in {"supports_prediction", "opposes_prediction"}
            if cls_id == 0:  # BENIGN
                expected_risk = "decreases_risk" if item["shap_value"] >= 0 else "increases_risk"
            else:
                expected_risk = "increases_risk" if item["shap_value"] >= 0 else "decreases_risk"
            assert item["risk_effect"] == expected_risk

    # Must be strictly JSON-serializable for SQLite / D1 storage
    encoded = json.dumps(results)
    assert isinstance(encoded, str)


def test_compute_global_shap_summary() -> None:
    model, X, y, feature_cols, id_to_label = _train_tiny_rf()
    explainer = create_explainer(model)
    summary = compute_global_shap_summary(
        X.iloc[:30],
        model,
        feature_cols,
        id_to_label,
        y_true=y[:30],
        top_n=4,
        top_per_class=2,
        explainer=explainer,
    )
    assert summary["sample_rows"] == 30
    assert len(summary["global_top_features"]) == 4
    assert "BENIGN" in summary["per_class_top_features"]
    assert "DDoS" in summary["per_class_top_features"]
    assert len(summary["per_class_top_features"]["BENIGN"]) == 2
