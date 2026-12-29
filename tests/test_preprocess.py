"""Unit tests for shared preprocessing module (src/preprocess.py)."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.preprocess import (
    deduplicate_frame,
    encode_labels,
    fit_schema,
    load_schema,
    normalize_columns,
    normalize_label,
    safe_stratified_split,
    save_schema,
    transform_features,
)


def _make_synthetic_df() -> pd.DataFrame:
    """Create a small synthetic CICIDS2017-like DataFrame with edge cases."""
    return pd.DataFrame(
        {
            " Flow ID ": ["f1", "f2", "f3", "f4", "f5", "f6"],
            "Source IP": ["10.0.0.1"] * 6,
            " Destination Port ": [80, 443, 80, 22, 8080, 53],
            "Constant Col": [7.0, 7.0, 7.0, 7.0, 7.0, 7.0],
            "  Flow Duration  ": [10.0, 20.0, 30.0, np.inf, 50.0, np.nan],
            "Total Fwd Packets": [1.0, 2.0, 3.0, 4.0, 5.0, 6.0],
            " Flow Bytes/s ": [100.0, 200.0, -np.inf, 400.0, 500.0, 600.0],
            " Label ": [
                "BENIGN",
                "BENIGN",
                "DDoS",
                "DDoS",
                "Web Attack \ufffd Brute Force",
                "PortScan",
            ],
        }
    )


def test_normalize_columns_and_labels() -> None:
    df = _make_synthetic_df()
    norm = normalize_columns(df)
    assert "Flow ID" in norm.columns
    assert "Flow Duration" in norm.columns
    assert "Label" in norm.columns
    assert normalize_label("Web Attack \ufffd Brute Force") == "Web Attack - Brute Force"
    assert normalize_label("benign ") == "BENIGN"


def test_encode_labels_binary_and_multiclass() -> None:
    s = pd.Series(["BENIGN", "DDoS", "Web Attack \ufffd XSS", "benign"])
    y_bin, y_multi = encode_labels(s)
    assert list(y_bin) == [0, 1, 1, 0]
    assert y_bin.dtype == np.int8
    assert list(y_multi) == ["BENIGN", "DDoS", "Web Attack - XSS", "BENIGN"]


def test_fit_schema_drops_identifiers_and_zero_variance_on_train_only() -> None:
    train_df = _make_synthetic_df()
    schema = fit_schema(train_df)

    assert "Flow ID" in schema["dropped_identifier_columns"]
    assert "Source IP" in schema["dropped_identifier_columns"]
    assert "Destination Port" in schema["dropped_identifier_columns"]
    assert "Constant Col" in schema["dropped_zero_variance_columns"]

    assert schema["feature_columns"] == [
        "Flow Duration",
        "Total Fwd Packets",
        "Flow Bytes/s",
    ]
    # Train medians after replacing inf/-inf with NaN:
    # Flow Duration finite values: [10, 20, 30, 50] -> median 25.0
    # Total Fwd Packets: [1, 2, 3, 4, 5, 6] -> median 3.5
    # Flow Bytes/s finite values: [100, 200, 400, 500, 600] -> median 400.0
    assert schema["medians"]["Flow Duration"] == pytest.approx(25.0)
    assert schema["medians"]["Total Fwd Packets"] == pytest.approx(3.5)
    assert schema["medians"]["Flow Bytes/s"] == pytest.approx(400.0)
    assert schema["multiclass_labels"][0] == "BENIGN"


def test_transform_features_imputes_without_dropping_rows() -> None:
    train_df = _make_synthetic_df()
    schema = fit_schema(train_df)

    # Serving DataFrame has NaN, +inf, -inf, non-numeric string, and Constant Col changing
    serving_df = pd.DataFrame(
        {
            "Flow Duration": [np.nan, np.inf, "bad_value"],
            "Total Fwd Packets": [2.0, -np.inf, 9.0],
            "Flow Bytes/s": [150.0, np.nan, -np.inf],
            "Constant Col": [1.0, 2.0, 3.0],
        }
    )

    out = transform_features(serving_df, schema, strict=True)
    # No rows dropped, exact column order, float32 dtype
    assert len(out) == 3
    assert list(out.columns) == schema["feature_columns"]
    assert all(dt == np.float32 for dt in out.dtypes)
    assert not out.isna().any().any()
    assert not np.isinf(out.to_numpy()).any()

    # Verify train-only medians were used
    assert out["Flow Duration"].iloc[0] == pytest.approx(25.0)
    assert out["Flow Duration"].iloc[1] == pytest.approx(25.0)
    assert out["Flow Duration"].iloc[2] == pytest.approx(25.0)
    assert out["Total Fwd Packets"].iloc[1] == pytest.approx(3.5)
    assert out["Flow Bytes/s"].iloc[1] == pytest.approx(400.0)
    assert out["Flow Bytes/s"].iloc[2] == pytest.approx(400.0)


def test_transform_features_strict_vs_non_strict_missing_column() -> None:
    schema = fit_schema(_make_synthetic_df())
    incomplete = pd.DataFrame({"Flow Duration": [12.0], "Total Fwd Packets": [3.0]})

    with pytest.raises(ValueError, match="Missing required feature columns"):
        transform_features(incomplete, schema, strict=True)

    safe_out = transform_features(incomplete, schema, strict=False)
    assert list(safe_out.columns) == schema["feature_columns"]
    assert safe_out["Flow Bytes/s"].iloc[0] == pytest.approx(400.0)


def test_schema_json_roundtrip(tmp_path: Path) -> None:
    schema = fit_schema(_make_synthetic_df())
    path = tmp_path / "feature_schema.json"
    save_schema(schema, path)
    loaded = load_schema(path)
    assert loaded == schema


def test_deduplicate_before_split_and_rare_classes_do_not_crash() -> None:
    rows = []
    # 20 benign, 12 DDoS, 3 rare, 1 ultra-rare singleton
    for i in range(20):
        rows.append({"f1": float(i), "f2": float(i * 2), "Label": "BENIGN"})
    for i in range(12):
        rows.append({"f1": float(i + 100), "f2": float(i), "Label": "DDoS"})
    for i in range(3):
        rows.append({"f1": float(i + 200), "f2": 1.0, "Label": "SQL Injection"})
    rows.append({"f1": 999.0, "f2": 999.0, "Label": "Heartbleed"})
    # Add exact duplicate row
    rows.append(dict(rows[0]))

    df = pd.DataFrame(rows)
    dedup = deduplicate_frame(df)
    assert len(dedup) == len(df) - 1

    train_df, val_df, test_df = safe_stratified_split(
        dedup, label_col="Label", train_size=0.70, val_size=0.15, test_size=0.15
    )
    assert len(train_df) + len(val_df) + len(test_df) == len(dedup)
    # Original rare labels preserved intact
    all_labels = set(train_df["Label"]) | set(val_df["Label"]) | set(test_df["Label"])
    assert "Heartbleed" in all_labels
    assert "SQL Injection" in all_labels
    # Singleton goes to train so stratification doesn't fail
    assert "Heartbleed" in set(train_df["Label"])


def test_distrinet_corrected_identifier_and_leakage_columns_dropped() -> None:
    df = pd.DataFrame(
        {
            "id": [1, 2, 3, 4],
            "Flow ID": ["a", "b", "c", "d"],
            "Src IP": ["192.168.10.1"] * 4,
            "Dst IP": ["192.168.10.2"] * 4,
            "Src Port": [12345, 12346, 12347, 12348],
            "Dst Port": [80, 443, 22, 8080],
            "Timestamp": ["2017-07-03 09:00:00"] * 4,
            "Attempted Category": [-1, 0, 1, 2],
            "Flow Packets/s": [10.0, 20.0, 30.0, 40.0],
            "Label": ["BENIGN", "BENIGN", "DDoS", "PortScan"],
        }
    )
    schema = fit_schema(df)
    for col in (
        "id",
        "Flow ID",
        "Src IP",
        "Dst IP",
        "Src Port",
        "Dst Port",
        "Timestamp",
        "Attempted Category",
    ):
        assert col in schema["dropped_identifier_columns"]
    assert schema["feature_columns"] == ["Flow Packets/s"]
