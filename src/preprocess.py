"""Shared preprocessing pipeline for CLOUD-IDS.

Used by:
- notebooks/01_data_cleaning.ipynb (training data preparation)
- api/main.py (local FastAPI inference, Phase 5)
- hf_space/app.py (Hugging Face Gradio Space inference, Phase 8)

All column cleaning, identifier/zero-variance dropping, train-only median
imputation, type casting, and feature ordering live here so training and
serving never drift.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

# Normalized (lowercase, single-space) names of identifier / leakage columns
# commonly found in CICIDS2017 and corrected CICIDS2017 exports.
IDENTIFIER_COLUMNS: frozenset[str] = frozenset(
    {
        "id",
        "unnamed: 0",
        "flow id",
        "src ip",
        "source ip",
        "dst ip",
        "destination ip",
        "src port",
        "source port",
        "dst port",
        "destination port",
        "timestamp",
        "attempted category",
    }
)

LABEL_CANDIDATES: tuple[str, ...] = ("label", "class", "attack_cat", "target")

SCHEMA_VERSION = 1
MIN_FEATURE_COVERAGE = 0.20
FLOW_ONLY_EVIDENCE_CEILING = 70


def normalize_column_name(name: str) -> str:
    """Strip surrounding whitespace and collapse internal runs of spaces."""
    return re.sub(r"\s+", " ", str(name).strip())


def normalize_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Return a shallow copy of df with normalized column names."""
    out = df.copy()
    out.columns = [normalize_column_name(c) for c in out.columns]
    return out


def find_label_column(df: pd.DataFrame) -> str:
    """Locate the target label column in a DataFrame (case-insensitive)."""
    by_lower = {normalize_column_name(c).lower(): c for c in df.columns}
    for candidate in LABEL_CANDIDATES:
        if candidate in by_lower:
            return by_lower[candidate]
    raise ValueError(
        f"Could not find label column. Expected one of {LABEL_CANDIDATES}, "
        f"got columns: {list(df.columns)[:15]}"
    )


def normalize_label(value: Any) -> str:
    """Clean raw attack/benign label strings (handles CICIDS2017 encoding quirks)."""
    if pd.isna(value):
        return "UNKNOWN"
    text = str(value).strip()
    # Replace common broken dash bytes from Windows-1252 / Latin-1 CSV exports
    text = text.replace("\ufffd", "-").replace("–", "-").replace("—", "-")
    text = re.sub(r"\s*-\s*", " - ", text)
    text = re.sub(r"\s+", " ", text).strip()
    if text.upper() == "BENIGN":
        return "BENIGN"
    return text


def encode_labels(series: pd.Series) -> tuple[pd.Series, pd.Series]:
    """Encode a raw label Series into (label_binary, label_multiclass).

    - label_binary: int8 (0 = BENIGN, 1 = ATTACK)
    - label_multiclass: normalized string label (e.g. 'BENIGN', 'DDoS', 'PortScan')
    """
    multiclass = series.map(normalize_label).astype("object")
    binary = (multiclass != "BENIGN").astype(np.int8)
    binary.name = "label_binary"
    multiclass.name = "label_multiclass"
    return binary, multiclass


def deduplicate_frame(df: pd.DataFrame) -> pd.DataFrame:
    """Drop exact duplicate rows and reset index (call BEFORE train/val/test split)."""
    return df.drop_duplicates().reset_index(drop=True)


def safe_stratified_split(
    df: pd.DataFrame,
    label_col: str,
    train_size: float = 0.70,
    val_size: float = 0.15,
    test_size: float = 0.15,
    random_state: int = 42,
    min_stratify_count: int = 4,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Split df into train/val/test without crashing on ultra-rare classes.

    Classes with fewer than `min_stratify_count` rows are temporarily grouped
    into a single stratification bucket ONLY for computing the split indices;
    their real labels remain untouched. If a bucket still has < 2 rows, those
    rows are placed in the training split.
    """
    total = train_size + val_size + test_size
    if not np.isclose(total, 1.0):
        raise ValueError(f"Split sizes must sum to 1.0, got {total:.4f}")

    strat_key = df[label_col].map(normalize_label)
    counts = strat_key.value_counts()
    rare_labels = set(counts[counts < min_stratify_count].index)
    bucket_key = strat_key.where(~strat_key.isin(rare_labels), other="__RARE__")

    # Separate singletons in __RARE__ (count < 2) so sklearn never raises
    bucket_counts = bucket_key.value_counts()
    unsplit_mask = bucket_key.isin(bucket_counts[bucket_counts < 2].index)
    unsplit_df = df.loc[unsplit_mask]
    split_df = df.loc[~unsplit_mask]
    split_key = bucket_key.loc[~unsplit_mask]

    temp_fraction = val_size + test_size
    # Guard against too few rows per class for the first split
    can_stratify_1 = (
        len(split_df) > 0
        and split_key.nunique() > 1
        and split_key.value_counts().min() >= 2
    )
    train_part, temp_part = train_test_split(
        split_df,
        test_size=temp_fraction,
        random_state=random_state,
        stratify=split_key if can_stratify_1 else None,
    )

    # Second split: val vs test
    relative_test = test_size / temp_fraction
    temp_key = bucket_key.loc[temp_part.index]
    can_stratify_2 = (
        len(temp_part) > 0
        and temp_key.nunique() > 1
        and temp_key.value_counts().min() >= 2
    )
    val_part, test_part = train_test_split(
        temp_part,
        test_size=relative_test,
        random_state=random_state,
        stratify=temp_key if can_stratify_2 else None,
    )

    if len(unsplit_df) > 0:
        train_part = pd.concat([train_part, unsplit_df], axis=0)

    return (
        train_part.reset_index(drop=True),
        val_part.reset_index(drop=True),
        test_part.reset_index(drop=True),
    )


def _to_numeric_clean_inf(series: pd.Series) -> pd.Series:
    """Coerce a Series to numeric float64 and convert inf/-inf to NaN."""
    num = pd.to_numeric(series, errors="coerce").astype(np.float64)
    return num.replace([np.inf, -np.inf], np.nan)


def fit_schema(
    train_df: pd.DataFrame,
    label_col: str | None = None,
    extra_drop_cols: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Fit preprocessing schema strictly on the training split.

    Determines:
    - Dropped identifier/leakage columns
    - Dropped zero-variance columns (nunique <= 1 on train, ignoring NaN)
    - Ordered list of retained feature columns
    - Train-only column medians (for serving-safe NaN/inf imputation)
    - Multiclass label mapping
    """
    df = normalize_columns(train_df)
    resolved_label = (
        normalize_column_name(label_col)
        if label_col is not None
        else find_label_column(df)
    )
    if resolved_label not in df.columns:
        raise ValueError(f"Label column '{resolved_label}' not found in DataFrame.")

    extra_drop_lower = {
        normalize_column_name(c).lower() for c in (extra_drop_cols or ())
    }
    always_drop_lower = IDENTIFIER_COLUMNS | extra_drop_lower | {
        resolved_label.lower(),
        "label_binary",
        "label_multiclass",
    }

    dropped_identifier_columns: list[str] = []
    dropped_zero_variance_columns: list[str] = []
    feature_columns: list[str] = []
    medians: dict[str, float] = {}

    for col in df.columns:
        if col.lower() in always_drop_lower:
            if col != resolved_label and col.lower() not in {
                "label_binary",
                "label_multiclass",
            }:
                dropped_identifier_columns.append(col)
            continue

        numeric_col = _to_numeric_clean_inf(df[col])
        n_unique = int(numeric_col.nunique(dropna=True))
        if n_unique <= 1:
            dropped_zero_variance_columns.append(col)
            continue

        median_val = numeric_col.median(skipna=True)
        safe_median = 0.0 if pd.isna(median_val) or not np.isfinite(median_val) else float(median_val)
        feature_columns.append(col)
        medians[col] = safe_median

    _, multiclass = encode_labels(df[resolved_label])
    unique_labels = sorted(set(multiclass.unique()))
    if "BENIGN" in unique_labels:
        unique_labels.remove("BENIGN")
        unique_labels = ["BENIGN"] + unique_labels
    multiclass_to_id = {lbl: idx for idx, lbl in enumerate(unique_labels)}

    return {
        "version": SCHEMA_VERSION,
        "label_column": resolved_label,
        "feature_columns": feature_columns,
        "dropped_identifier_columns": dropped_identifier_columns,
        "dropped_zero_variance_columns": dropped_zero_variance_columns,
        "medians": medians,
        "multiclass_labels": unique_labels,
        "multiclass_to_id": multiclass_to_id,
    }


def transform_features(
    df: pd.DataFrame,
    schema: dict[str, Any],
    strict: bool = False,
) -> pd.DataFrame:
    """Transform raw flow rows using a fitted schema.

    Guarantees:
    - Never drops rows (safe for single-request FastAPI & HF Space serving)
    - Coerces invalid strings to NaN and replaces inf/-inf with NaN
    - Imputes NaN using train-only medians from schema['medians']
    - Outputs exact feature order as float32
    """
    norm_df = normalize_columns(df)
    feature_columns: list[str] = list(schema["feature_columns"])
    medians: dict[str, float] = schema.get("medians", {})

    if strict:
        missing = [c for c in feature_columns if c not in norm_df.columns]
        if missing:
            raise ValueError(f"Missing required feature columns: {missing}")

    reindexed = norm_df.reindex(columns=feature_columns)
    data: dict[str, np.ndarray] = {}
    for col in feature_columns:
        numeric_col = _to_numeric_clean_inf(reindexed[col])
        fill_val = float(medians.get(col, 0.0))
        if not np.isfinite(fill_val):
            fill_val = 0.0
        data[col] = numeric_col.fillna(fill_val).astype(np.float32).to_numpy()

    return pd.DataFrame(data, columns=feature_columns, index=df.index)


def assess_feature_completeness(
    data: dict[str, Any] | pd.DataFrame,
    schema: dict[str, Any],
    *,
    min_coverage: float = MIN_FEATURE_COVERAGE,
) -> dict[str, Any]:
    """Measure how many expected numeric features are present and finite.

    Returns {provided_count, expected_count, coverage, evidence_score, sufficient,
    missing_sample}. `evidence_score` (0..100) caps flow-only records at 70 to
    reflect that raw IPs, ports, and packet payloads are absent by design.
    """
    feature_columns: list[str] = list(schema.get("feature_columns", []))
    expected = len(feature_columns)
    if expected == 0:
        return {
            "provided_count": 0,
            "expected_count": 0,
            "coverage": 0.0,
            "evidence_score": 0,
            "sufficient": False,
            "missing_sample": [],
        }

    if isinstance(data, pd.DataFrame):
        if len(data) == 0:
            return {
                "provided_count": 0,
                "expected_count": expected,
                "coverage": 0.0,
                "evidence_score": 0,
                "sufficient": False,
                "missing_sample": feature_columns[:5],
            }
        norm_df = normalize_columns(data)
        missing_sample: list[str] = []
        col_lookup = {str(c).lower(): c for c in norm_df.columns}
        valid_masks: list[np.ndarray] = []
        for col in feature_columns:
            actual = col_lookup.get(col.lower())
            if actual is None:
                if len(missing_sample) < 5:
                    missing_sample.append(col)
                continue
            vals = _to_numeric_clean_inf(norm_df[actual])
            valid_masks.append(vals.notna().to_numpy())
        if valid_masks:
            per_row = np.sum(np.vstack(valid_masks), axis=0)
            provided = int(np.min(per_row))
            avg_provided = float(np.mean(per_row))
        else:
            provided = 0
            avg_provided = 0.0
        coverage = avg_provided / expected
        evidence_score = int(round(max(0.0, min(1.0, coverage)) * FLOW_ONLY_EVIDENCE_CEILING))
        return {
            "provided_count": provided,
            "expected_count": expected,
            "coverage": round(coverage, 4),
            "evidence_score": evidence_score,
            "sufficient": (provided / expected) >= min_coverage,
            "missing_sample": missing_sample,
        }

    # Single dict record
    norm_map = {normalize_column_name(k): v for k, v in data.items()}
    norm_lower = {k.lower(): v for k, v in norm_map.items()}
    provided = 0
    missing_sample = []
    for col in feature_columns:
        raw_val = norm_lower.get(col.lower())
        if raw_val is None or (isinstance(raw_val, str) and raw_val.strip() == ""):
            if len(missing_sample) < 5:
                missing_sample.append(col)
            continue
        try:
            num = float(raw_val)
        except (TypeError, ValueError):
            if len(missing_sample) < 5:
                missing_sample.append(col)
            continue
        if np.isfinite(num):
            provided += 1
        elif len(missing_sample) < 5:
            missing_sample.append(col)

    coverage = provided / expected
    evidence_score = int(round(max(0.0, min(1.0, coverage)) * FLOW_ONLY_EVIDENCE_CEILING))
    return {
        "provided_count": provided,
        "expected_count": expected,
        "coverage": round(coverage, 4),
        "evidence_score": evidence_score,
        "sufficient": coverage >= min_coverage,
        "missing_sample": missing_sample,
    }


def save_schema(schema: dict[str, Any], path: str | Path) -> Path:
    """Persist feature schema JSON to disk."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(schema, fh, indent=2, sort_keys=False)
    return out_path


def load_schema(path: str | Path) -> dict[str, Any]:
    """Load feature schema JSON from disk."""
    in_path = Path(path)
    with in_path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def iter_csv_chunks(
    csv_paths: Iterable[str | Path],
    chunksize: int = 100_000,
    encoding: str = "latin1",
) -> Iterator[pd.DataFrame]:
    """Yield normalized CSV chunks to stay within the 16 GB RAM budget."""
    for path in csv_paths:
        for chunk in pd.read_csv(
            path,
            chunksize=chunksize,
            low_memory=False,
            encoding=encoding,
        ):
            yield normalize_columns(chunk)
