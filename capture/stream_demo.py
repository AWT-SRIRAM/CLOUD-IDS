"""Rate-limited live flow stream replay for CLOUD-IDS demos (HF Space or local API).

Streams a curated mix of BENIGN, diverse attacks, and intentional burst repeats
from data/sample.csv so the dashboard visibly flashes new alerts and folds bursts
(x2 -> x3) in real time without overwhelming free-tier quotas.

Examples:
    python capture/stream_demo.py --dry-run
    python capture/stream_demo.py --target hf --interval 5 --limit 15
    python capture/stream_demo.py --target local --interval 2 --limit 15
"""

from __future__ import annotations

import argparse
import json
import math
import time
from pathlib import Path
from typing import Any

import httpx
import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SAMPLE_PATH = REPO_ROOT / "data" / "sample.csv"
DEFAULT_HF_URL = "https://sriiiii7777-cloud-ids-db.hf.space"
DEFAULT_LOCAL_URL = "http://127.0.0.1:8000"
LABEL_COLS_LOWER = frozenset({"label", "label_binary", "label_multiclass"})


def _find_label_column(df: pd.DataFrame) -> str | None:
    for col in df.columns:
        low = str(col).strip().lower()
        if low in ("label_multiclass", "label"):
            return str(col)
    return None


def _sanitize_record(raw: dict[str, Any]) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for key, val in raw.items():
        if str(key).strip().lower() in LABEL_COLS_LOWER:
            continue
        if isinstance(val, float) and (math.isnan(val) or math.isinf(val)):
            clean[str(key)] = None
        elif pd.isna(val):
            clean[str(key)] = None
        elif hasattr(val, "item"):
            scalar = val.item()
            if isinstance(scalar, float) and (math.isnan(scalar) or math.isinf(scalar)):
                clean[str(key)] = None
            else:
                clean[str(key)] = scalar
        else:
            clean[str(key)] = val
    return clean


def build_curated_stream(df: pd.DataFrame, limit: int = 15) -> list[dict[str, Any]]:
    """Build a demo stream mixing benign, diverse attacks, and intentional burst repeats.

    Returns list of dicts: {expected_label, is_repeat, features}.
    """
    safe_limit = max(1, min(int(limit), 100))
    if len(df) == 0:
        return []

    label_col = _find_label_column(df)
    records: list[tuple[str, dict[str, Any]]] = []
    for idx in range(len(df)):
        row = df.iloc[idx].to_dict()
        lbl = str(row.get(label_col, "UNKNOWN")).strip() if label_col else "UNKNOWN"
        records.append((lbl, _sanitize_record(row)))

    if not label_col:
        return [
            {"expected_label": lbl, "is_repeat": False, "features": feats}
            for lbl, feats in records[:safe_limit]
        ]

    benign_pool = [r for r in records if r[0].upper() == "BENIGN"]
    attack_by_label: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for lbl, feats in records:
        if lbl.upper() == "BENIGN":
            continue
        attack_by_label.setdefault(lbl, []).append((lbl, feats))

    if not attack_by_label:
        return [
            {"expected_label": lbl, "is_repeat": False, "features": feats}
            for lbl, feats in benign_pool[:safe_limit]
        ]

    # Pick preferred burst-demo attack labels if present
    preferred = ["DoS Hulk", "DoS Slowhttptest", "DDoS", "PortScan", "Bot", "FTP - Patator"]
    ordered_labels = [l for l in preferred if l in attack_by_label] + [
        l for l in attack_by_label if l not in preferred
    ]
    primary_lbl = ordered_labels[0]
    secondary_lbl = ordered_labels[1] if len(ordered_labels) > 1 else ordered_labels[0]

    def _pick(lbl: str, idx: int = 0) -> tuple[str, dict[str, Any]]:
        pool = attack_by_label[lbl]
        return pool[idx % len(pool)]

    stream: list[dict[str, Any]] = []

    def _push(item: tuple[str, dict[str, Any]], *, is_repeat: bool = False) -> None:
        if len(stream) < safe_limit:
            stream.append(
                {
                    "expected_label": item[0],
                    "is_repeat": is_repeat,
                    "features": item[1],
                }
            )

    # Intentional burst pattern so dashboard visibly flashes & folds (x2 -> x3)
    _push(_pick(primary_lbl, 0))
    if benign_pool:
        _push(benign_pool[0 % len(benign_pool)])
    _push(_pick(primary_lbl, 0), is_repeat=True)  # -> x2 fold
    if len(ordered_labels) > 1:
        _push(_pick(secondary_lbl, 0))
    _push(_pick(primary_lbl, 0), is_repeat=True)  # -> x3 fold
    if benign_pool:
        _push(benign_pool[1 % len(benign_pool)])
    if len(ordered_labels) > 1:
        _push(_pick(secondary_lbl, 0), is_repeat=True)  # -> x2 fold

    # Fill remaining slots with diverse attacks and occasional benign rows
    div_idx = 2
    ben_idx = 2
    while len(stream) < safe_limit:
        if div_idx < len(ordered_labels):
            _push(_pick(ordered_labels[div_idx], 0))
            div_idx += 1
        elif benign_pool and len(stream) % 4 == 0:
            _push(benign_pool[ben_idx % len(benign_pool)])
            ben_idx += 1
        else:
            lbl = ordered_labels[div_idx % len(ordered_labels)]
            _push(_pick(lbl, 0), is_repeat=True)
            div_idx += 1

    return stream[:safe_limit]


def _parse_gradio_sse(sse_text: str) -> dict[str, Any]:
    """Extract the summary JSON object from Gradio 6 SSE event stream text."""
    event_name = ""
    for raw_line in sse_text.splitlines():
        line = raw_line.strip()
        if line.startswith("event:"):
            event_name = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            payload = line.split(":", 1)[1].strip()
            if event_name == "error":
                raise RuntimeError(f"Gradio Space error: {payload[:240]}")
            if event_name == "complete":
                data = json.loads(payload)
                if isinstance(data, list) and data and isinstance(data[0], str):
                    return json.loads(data[0])
                raise RuntimeError(f"Unexpected Gradio response payload: {payload[:240]}")
    raise RuntimeError("Gradio SSE stream ended without a 'complete' event.")


def send_flow_hf(
    client: httpx.Client,
    base_url: str,
    features: dict[str, Any],
    top_k: int = 5,
    timeout: float = 90.0,
) -> dict[str, Any]:
    """Send one flow to the live Hugging Face Gradio Space API."""
    root = base_url.rstrip("/")
    body = json.dumps({"data": [json.dumps(features, allow_nan=False), int(top_k)]})
    start_resp = client.post(
        f"{root}/gradio_api/call/score_single_json",
        content=body,
        headers={"Content-Type": "application/json"},
        timeout=timeout,
    )
    start_resp.raise_for_status()
    event_id = start_resp.json()["event_id"]

    result_resp = client.get(
        f"{root}/gradio_api/call/score_single_json/{event_id}",
        timeout=timeout,
    )
    result_resp.raise_for_status()
    return _parse_gradio_sse(result_resp.text)


def send_flow_local(
    client: httpx.Client,
    base_url: str,
    features: dict[str, Any],
    top_k: int = 5,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Send one flow to local FastAPI /predict."""
    root = base_url.rstrip("/")
    payload = json.dumps(
        {"features": features, "source": "stream_demo", "top_k": int(top_k)},
        allow_nan=False,
    )
    resp = client.post(
        f"{root}/predict",
        content=payload,
        headers={"Content-Type": "application/json"},
        timeout=timeout,
    )
    resp.raise_for_status()
    return resp.json()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Rate-limited CLOUD-IDS live demo streamer")
    parser.add_argument("--target", choices=("hf", "local"), default="hf", help="Send flows to HF Space or local API")
    parser.add_argument("--hf-url", default=DEFAULT_HF_URL, help="Hugging Face Space base URL")
    parser.add_argument("--local-url", default=DEFAULT_LOCAL_URL, help="Local FastAPI base URL")
    parser.add_argument("--sample", default=str(DEFAULT_SAMPLE_PATH), help="Path to sample CSV")
    parser.add_argument("--interval", type=float, default=5.0, help="Seconds between flows (default: 5.0)")
    parser.add_argument("--limit", type=int, default=15, help="Maximum flows to send (default: 15)")
    parser.add_argument("--top-k", type=int, default=5, help="Top SHAP features per flow")
    parser.add_argument("--dry-run", action="store_true", help="Print the curated stream without sending requests")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    sample_path = Path(args.sample)
    if not sample_path.exists():
        print(f"Sample CSV not found: {sample_path}")
        return 1

    df = pd.read_csv(sample_path)
    stream = build_curated_stream(df, limit=args.limit)
    if not stream:
        print("No flows available in sample CSV.")
        return 1

    interval = max(0.5, float(args.interval))
    target_label = args.hf_url if args.target == "hf" else args.local_url
    print(f"CLOUD-IDS stream demo: {len(stream)} flow(s) -> {args.target} ({target_label}) every {interval:.1f}s")

    if args.dry_run:
        for i, item in enumerate(stream, start=1):
            tag = " [repeat]" if item["is_repeat"] else ""
            print(f"  [{i:02d}/{len(stream):02d}] {item['expected_label']}{tag} ({len(item['features'])} features)")
        return 0

    inserted = 0
    folded = 0
    errors = 0
    with httpx.Client() as client:
        for i, item in enumerate(stream, start=1):
            rep_tag = " [repeat]" if item["is_repeat"] else ""
            try:
                if args.target == "hf":
                    res = send_flow_hf(client, args.hf_url, item["features"], top_k=args.top_k)
                    d1_status = str(res.get("d1_status", ""))
                    if "folded" in d1_status:
                        folded += 1
                    elif "saved" in d1_status:
                        inserted += 1
                    print(
                        f"[{i:02d}/{len(stream):02d}] {res.get('predicted_label', item['expected_label'])}{rep_tag} "
                        f"({res.get('severity', '?')}) -> {d1_status} | report: {res.get('report_status', '—')}"
                    )
                else:
                    res = send_flow_local(client, args.local_url, item["features"], top_k=args.top_k)
                    if res.get("deduplicated"):
                        folded += 1
                        st = f"folded (x{res.get('repeat_count', 2)})"
                    elif res.get("persisted"):
                        inserted += 1
                        st = f"saved (#{res.get('alert_id')})"
                    else:
                        st = "skipped (BENIGN)"
                    print(
                        f"[{i:02d}/{len(stream):02d}] {res.get('predicted_label', item['expected_label'])}{rep_tag} "
                        f"({res.get('severity', '?')}) -> {st}"
                    )
            except Exception as exc:
                errors += 1
                print(f"[{i:02d}/{len(stream):02d}] {item['expected_label']}{rep_tag} -> ERROR: {exc}")

            if i < len(stream):
                time.sleep(interval)

    print(f"Done: {inserted} new alert(s), {folded} folded burst(s), {errors} error(s).")
    return 0 if errors == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
