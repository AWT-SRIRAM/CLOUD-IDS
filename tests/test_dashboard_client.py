"""Unit tests for the Phase 6 dashboard httpx API client helpers."""

from __future__ import annotations

import json

import numpy as np
import pandas as pd

from dashboard.api_client import (
    DEFAULT_CHUNK_SIZE,
    MAX_CHUNK_SIZE,
    iter_chunks,
    sanitize_rows,
    strip_label_columns,
)


def test_strip_label_columns_case_insensitive() -> None:
    df = pd.DataFrame(
        {
            "Flow Duration": [1.0, 2.0],
            " Label ": ["BENIGN", "DDoS"],
            "label_binary": [0, 1],
            "LABEL_MULTICLASS": ["BENIGN", "DDoS"],
            "Total Fwd Packets": [3.0, 4.0],
        }
    )
    cleaned = strip_label_columns(df)
    assert list(cleaned.columns) == ["Flow Duration", "Total Fwd Packets"]


def test_sanitize_rows_converts_nan_and_inf_for_strict_json() -> None:
    df = pd.DataFrame(
        {
            "Flow Duration": [10.0, np.nan, np.inf, -np.inf],
            "Total Fwd Packets": [1, 2, 3, 4],
            "Label": ["BENIGN", "DDoS", "DDoS", "PortScan"],
        }
    )
    rows = sanitize_rows(df)
    assert len(rows) == 4
    assert "Label" not in rows[0]
    assert rows[0]["Flow Duration"] == 10.0
    assert rows[1]["Flow Duration"] is None
    assert rows[2]["Flow Duration"] is None
    assert rows[3]["Flow Duration"] is None

    # Must encode with allow_nan=False (strict JSON)
    encoded = json.dumps(rows, allow_nan=False)
    assert isinstance(encoded, str)


def test_iter_chunks_defaults_and_bounds() -> None:
    items = [{"x": i} for i in range(125)]
    chunks = list(iter_chunks(items))
    assert DEFAULT_CHUNK_SIZE == 50
    assert [len(c) for c in chunks] == [50, 50, 25]

    # Upper bound enforced at MAX_CHUNK_SIZE (500)
    big = [{"x": i} for i in range(550)]
    big_chunks = list(iter_chunks(big, chunk_size=9999))
    assert [len(c) for c in big_chunks] == [MAX_CHUNK_SIZE, 50]
