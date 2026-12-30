"""Thin httpx client for the local CLOUD-IDS FastAPI service.

Keeps ML models and SHAP completely out of the Streamlit process so RAM stays
light and dashboard demos exercise the real API end-to-end.
"""

from __future__ import annotations

import math
import os
from collections.abc import Iterator, Sequence
from typing import Any

import httpx
import pandas as pd

DEFAULT_API_URL = os.getenv("IDS_API_URL", "http://127.0.0.1:8000")
DEFAULT_CHUNK_SIZE = 50
MAX_CHUNK_SIZE = 500
LABEL_COLUMNS_LOWER = frozenset({"label", "label_binary", "label_multiclass"})


def strip_label_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Drop ground-truth label columns (case-insensitive) before replay."""
    keep_cols = [
        col for col in df.columns if str(col).strip().lower() not in LABEL_COLUMNS_LOWER
    ]
    return df.loc[:, keep_cols].copy()


def _sanitize_value(value: Any) -> Any:
    """Convert NaN / inf / -inf / pandas NA values to None for strict JSON."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int,)):
        return int(value)
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass
    # Handle numpy scalar types cleanly
    if hasattr(value, "item"):
        try:
            scalar = value.item()
            if isinstance(scalar, float) and not math.isfinite(scalar):
                return None
            return scalar
        except (TypeError, ValueError):
            pass
    return value


def sanitize_rows(df: pd.DataFrame) -> list[dict[str, Any]]:
    """Strip label columns and convert DataFrame rows into strict-JSON dicts."""
    clean_df = strip_label_columns(df)
    records = clean_df.to_dict(orient="records")
    return [
        {str(k): _sanitize_value(v) for k, v in row.items()}
        for row in records
    ]


def iter_chunks(
    rows: Sequence[dict[str, Any]],
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Iterator[list[dict[str, Any]]]:
    """Yield slices bounded between 1 and MAX_CHUNK_SIZE (500)."""
    size = max(1, min(int(chunk_size), MAX_CHUNK_SIZE))
    for start in range(0, len(rows), size):
        yield list(rows[start : start + size])


class IDSClient:
    """Synchronous httpx wrapper around the local CLOUD-IDS FastAPI endpoints."""

    def __init__(self, base_url: str = DEFAULT_API_URL) -> None:
        self.base_url = base_url.rstrip("/")

    def _get(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(f"{self.base_url}{path}", params=params)
            resp.raise_for_status()
            return resp.json()

    def check_health(self) -> dict[str, Any]:
        return self._get("/health", timeout=5.0)

    def get_stats(self) -> dict[str, Any]:
        return self._get("/stats", timeout=10.0)

    def list_alerts(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        severity: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        if severity and severity.upper() != "ALL":
            params["severity"] = severity.upper()
        return self._get("/alerts", params=params, timeout=15.0)

    def get_alert(self, alert_id: int) -> dict[str, Any]:
        return self._get(f"/alerts/{int(alert_id)}", timeout=10.0)

    def predict_batch(
        self,
        flows: list[dict[str, Any]],
        *,
        source: str = "replay",
        top_k: int = 5,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        """POST a chunk of flows to /predict/batch with generous CPU SHAP timeout."""
        payload = {
            "flows": flows,
            "source": source,
            "top_k": int(top_k),
        }
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(f"{self.base_url}/predict/batch", json=payload)
            resp.raise_for_status()
            return resp.json()

    def generate_report(
        self,
        alert_id: int,
        *,
        force: bool = False,
        use_fallback: bool = False,
        timeout: float = 95.0,
    ) -> dict[str, Any]:
        """POST /alerts/{alert_id}/report to generate/cache an incident summary."""
        params = {
            "force": str(bool(force)).lower(),
            "use_fallback": str(bool(use_fallback)).lower(),
        }
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(
                f"{self.base_url}/alerts/{int(alert_id)}/report",
                params=params,
            )
            resp.raise_for_status()
            return resp.json()
