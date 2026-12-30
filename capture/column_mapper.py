"""Column normalization and alias mapping between CICFlowMeter and CICIDS2017.

Works even if `models/feature_schema.json` is not on disk yet:
- Without a schema: normalizes column names, applies CICFlowMeter <-> Distrinet
  aliases, and strips ground-truth label columns.
- With a schema: also reports `matched`, `mapped_via_alias`, and `missing_imputed`
  counts so you know which features will be imputed by `src/preprocess.py`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pandas as pd

LABEL_COLUMNS_LOWER = frozenset({"label", "label_binary", "label_multiclass"})

# Maps normalized lowercase CICFlowMeter / abbreviated column names to canonical
# CICIDS2017 / Distrinet column names.
CICFLOWMETER_ALIASES: dict[str, str] = {
    "dst port": "Destination Port",
    "src port": "Source Port",
    "tot fwd pkts": "Total Fwd Packets",
    "tot bwd pkts": "Total Backward Packets",
    "totlen fwd pkts": "Total Length of Fwd Packets",
    "totlen bwd pkts": "Total Length of Bwd Packets",
    "fwd pkt len max": "Fwd Packet Length Max",
    "fwd pkt len min": "Fwd Packet Length Min",
    "fwd pkt len mean": "Fwd Packet Length Mean",
    "fwd pkt len std": "Fwd Packet Length Std",
    "bwd pkt len max": "Bwd Packet Length Max",
    "bwd pkt len min": "Bwd Packet Length Min",
    "bwd pkt len mean": "Bwd Packet Length Mean",
    "bwd pkt len std": "Bwd Packet Length Std",
    "flow byts/s": "Flow Bytes/s",
    "flow pkts/s": "Flow Packets/s",
    "flow iat mean": "Flow IAT Mean",
    "flow iat std": "Flow IAT Std",
    "flow iat max": "Flow IAT Max",
    "flow iat min": "Flow IAT Min",
    "fwd iat tot": "Fwd IAT Total",
    "fwd iat mean": "Fwd IAT Mean",
    "fwd iat std": "Fwd IAT Std",
    "fwd iat max": "Fwd IAT Max",
    "fwd iat min": "Fwd IAT Min",
    "bwd iat tot": "Bwd IAT Total",
    "bwd iat mean": "Bwd IAT Mean",
    "bwd iat std": "Bwd IAT Std",
    "bwd iat max": "Bwd IAT Max",
    "bwd iat min": "Bwd IAT Min",
    "fwd pkts/s": "Fwd Packets/s",
    "bwd pkts/s": "Bwd Packets/s",
    "pkt len min": "Min Packet Length",
    "pkt len max": "Max Packet Length",
    "pkt len mean": "Packet Length Mean",
    "pkt len std": "Packet Length Std",
    "pkt len var": "Packet Length Variance",
    "fin flag cnt": "FIN Flag Count",
    "syn flag cnt": "SYN Flag Count",
    "rst flag cnt": "RST Flag Count",
    "psh flag cnt": "PSH Flag Count",
    "ack flag cnt": "ACK Flag Count",
    "urg flag cnt": "URG Flag Count",
    "cwe flag count": "CWE Flag Count",
    "ece flag cnt": "ECE Flag Count",
    "down/up ratio": "Down/Up Ratio",
    "pkt size avg": "Average Packet Size",
    "fwd seg size avg": "Avg Fwd Segment Size",
    "bwd seg size avg": "Avg Bwd Segment Size",
    "fwd header len": "Fwd Header Length",
    "bwd header len": "Bwd Header Length",
    "init fwd win byts": "Init_Win_bytes_forward",
    "init bwd win byts": "Init_Win_bytes_backward",
    "fwd act data pkts": "act_data_pkt_fwd",
    "fwd seg size min": "min_seg_size_forward",
}


def _norm(name: str) -> str:
    return re.sub(r"\s+", " ", str(name).strip())


def load_optional_feature_columns(schema_path: str | Path | None) -> list[str] | None:
    """Load `feature_columns` from schema JSON if present, else return None."""
    if schema_path is None:
        return None
    path = Path(schema_path)
    if not path.exists():
        return None
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    cols = data.get("feature_columns")
    return [str(c) for c in cols] if isinstance(cols, list) else None


def map_flow_columns(
    df: pd.DataFrame,
    feature_columns: list[str] | None = None,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Normalize flow columns, apply CICFlowMeter aliases, and strip labels.

    Returns (mapped_df, report) where report contains:
    - matched: count of exact schema matches (or None if no schema)
    - mapped_via_alias: list of "src -> dst" renames applied
    - missing_imputed: list of schema features absent (to be imputed by preprocess.py)
    """
    keep_cols: list[str] = []
    rename_map: dict[str, str] = {}
    mapped_via_alias: list[str] = []

    schema_lookup = (
        {_norm(c).lower(): c for c in feature_columns}
        if feature_columns is not None
        else {}
    )

    for raw_col in df.columns:
        cleaned = _norm(raw_col)
        lower = cleaned.lower()
        if lower in LABEL_COLUMNS_LOWER:
            continue

        keep_cols.append(raw_col)
        if schema_lookup and lower in schema_lookup:
            target = schema_lookup[lower]
            rename_map[raw_col] = target
        elif lower in CICFLOWMETER_ALIASES:
            target = CICFLOWMETER_ALIASES[lower]
            # Prefer exact casing from schema if present
            if schema_lookup and target.lower() in schema_lookup:
                target = schema_lookup[target.lower()]
            rename_map[raw_col] = target
            mapped_via_alias.append(f"{cleaned} -> {target}")
        else:
            rename_map[raw_col] = cleaned

    out = df.loc[:, keep_cols].rename(columns=rename_map).copy()
    # If two columns mapped to the same canonical name, keep the first
    out = out.loc[:, ~out.columns.duplicated(keep="first")]

    if feature_columns is None:
        report: dict[str, Any] = {
            "schema_loaded": False,
            "matched": None,
            "mapped_via_alias": mapped_via_alias,
            "missing_imputed": [],
        }
    else:
        present = set(out.columns)
        matched_count = sum(1 for c in feature_columns if c in present)
        missing = [c for c in feature_columns if c not in present]
        report = {
            "schema_loaded": True,
            "matched": matched_count,
            "mapped_via_alias": mapped_via_alias,
            "missing_imputed": missing,
        }

    return out, report
