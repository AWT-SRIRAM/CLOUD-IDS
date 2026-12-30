"""PCAP / Live-Capture / CICFlowMeter CSV-to-API sender for CLOUD-IDS (Phase 9).

Supports three modes:
1. `--csv <flows.csv>`     : Ingest flow CSV exported by the matching CICFlowMeter version.
2. `--pcap <file.pcap>`    : Convert .pcap via `--cicflowmeter-cmd` (recommended, shell=False)
                             or fall back to the lightweight Scapy flow aggregator.
3. `--live <interface>`    : Capture live packets with lazy-imported Scapy (graceful fallback
                             instructions if Scapy / Npcap / admin privileges are unavailable).

Unit parity rule for the Scapy fallback:
- `Flow Duration` and all `IAT` features are emitted in **microseconds** (* 1e6).
- `Flow Bytes/s` and `Flow Packets/s` are emitted in **per-second** units.
"""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any

import httpx
import numpy as np
import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from capture.column_mapper import load_optional_feature_columns, map_flow_columns  # noqa: E402
from dashboard.api_client import (  # noqa: E402
    DEFAULT_API_URL,
    DEFAULT_CHUNK_SIZE,
    IDSClient,
    iter_chunks,
    sanitize_rows,
)

DEFAULT_SCHEMA_PATH = REPO_ROOT / "models" / "feature_schema.json"
DEFAULT_SUBPROCESS_TIMEOUT = 120


class CaptureUnavailableError(RuntimeError):
    """Raised when live/PCAP capture tools (Scapy/Npcap/CICFlowMeter) are unavailable."""


def _calc_stats(values: list[float]) -> tuple[float, float, float, float]:
    """Return (mean, std, max, min) for a list of floats, or zeros if empty."""
    if not values:
        return 0.0, 0.0, 0.0, 0.0
    arr = np.asarray(values, dtype=np.float64)
    return float(arr.mean()), float(arr.std()), float(arr.max()), float(arr.min())


def aggregate_packet_records(packet_records: list[dict[str, Any]]) -> pd.DataFrame:
    """Aggregate normalized packet dicts into bidirectional 5-tuple flow rows.

    Each packet dict contains:
        timestamp (float, seconds), src_ip, dst_ip, src_port, dst_port, proto,
        length (int, bytes), tcp_flags (str, e.g. 'S', 'SA', 'F', 'R', 'P', 'A', 'U')

    Emits:
    - Flow Duration & all IAT features in **microseconds** (matching CICFlowMeter/CICIDS2017)
    - Flow Bytes/s & Flow Packets/s in **per-second** units
    """
    if not packet_records:
        return pd.DataFrame()

    flows: dict[tuple[Any, ...], dict[str, Any]] = defaultdict(
        lambda: {
            "fwd_key": None,
            "all_ts": [],
            "fwd_ts": [],
            "bwd_ts": [],
            "all_lens": [],
            "fwd_lens": [],
            "bwd_lens": [],
            "flags": {"F": 0, "S": 0, "R": 0, "P": 0, "A": 0, "U": 0},
        }
    )

    for pkt in sorted(packet_records, key=lambda p: float(p["timestamp"])):
        src = (str(pkt["src_ip"]), int(pkt["src_port"]))
        dst = (str(pkt["dst_ip"]), int(pkt["dst_port"]))
        proto = int(pkt["proto"])
        # Order-independent key so both directions merge into one flow
        a, b = (src, dst) if src <= dst else (dst, src)
        key = (a[0], a[1], b[0], b[1], proto)

        state = flows[key]
        if state["fwd_key"] is None:
            state["fwd_key"] = src

        ts = float(pkt["timestamp"])
        length = float(pkt["length"])
        state["all_ts"].append(ts)
        state["all_lens"].append(length)
        if src == state["fwd_key"]:
            state["fwd_ts"].append(ts)
            state["fwd_lens"].append(length)
        else:
            state["bwd_ts"].append(ts)
            state["bwd_lens"].append(length)

        flag_str = str(pkt.get("tcp_flags", "") or "").upper()
        for ch in ("F", "S", "R", "P", "A", "U"):
            if ch in flag_str:
                state["flags"][ch] += 1

    rows: list[dict[str, float]] = []
    for state in flows.values():
        all_ts = state["all_ts"]
        duration_sec = max(all_ts[-1] - all_ts[0], 0.0) if len(all_ts) > 1 else 0.0
        duration_us = duration_sec * 1_000_000.0  # Microseconds for CICIDS2017 parity

        all_iats_us = [(all_ts[i] - all_ts[i - 1]) * 1_000_000.0 for i in range(1, len(all_ts))]
        fwd_iats_us = [
            (state["fwd_ts"][i] - state["fwd_ts"][i - 1]) * 1_000_000.0
            for i in range(1, len(state["fwd_ts"]))
        ]
        bwd_iats_us = [
            (state["bwd_ts"][i] - state["bwd_ts"][i - 1]) * 1_000_000.0
            for i in range(1, len(state["bwd_ts"]))
        ]

        fwd_mean, fwd_std, fwd_max, fwd_min = _calc_stats(state["fwd_lens"])
        bwd_mean, bwd_std, bwd_max, bwd_min = _calc_stats(state["bwd_lens"])
        all_mean, all_std, all_max, all_min = _calc_stats(state["all_lens"])
        iat_mean, iat_std, iat_max, iat_min = _calc_stats(all_iats_us)
        fiat_mean, fiat_std, fiat_max, fiat_min = _calc_stats(fwd_iats_us)
        biat_mean, biat_std, biat_max, biat_min = _calc_stats(bwd_iats_us)

        total_bytes = float(sum(state["all_lens"]))
        total_pkts = float(len(state["all_lens"]))
        denom_sec = duration_sec if duration_sec > 0.0 else 0.0

        rows.append(
            {
                "Flow Duration": duration_us,
                "Total Fwd Packets": float(len(state["fwd_lens"])),
                "Total Backward Packets": float(len(state["bwd_lens"])),
                "Total Length of Fwd Packets": float(sum(state["fwd_lens"])),
                "Total Length of Bwd Packets": float(sum(state["bwd_lens"])),
                "Fwd Packet Length Max": fwd_max,
                "Fwd Packet Length Min": fwd_min,
                "Fwd Packet Length Mean": fwd_mean,
                "Fwd Packet Length Std": fwd_std,
                "Bwd Packet Length Max": bwd_max,
                "Bwd Packet Length Min": bwd_min,
                "Bwd Packet Length Mean": bwd_mean,
                "Bwd Packet Length Std": bwd_std,
                # Per-second rates (NOT microseconds)
                "Flow Bytes/s": (total_bytes / denom_sec) if denom_sec > 0.0 else 0.0,
                "Flow Packets/s": (total_pkts / denom_sec) if denom_sec > 0.0 else 0.0,
                "Fwd Packets/s": (float(len(state["fwd_lens"])) / denom_sec) if denom_sec > 0.0 else 0.0,
                "Bwd Packets/s": (float(len(state["bwd_lens"])) / denom_sec) if denom_sec > 0.0 else 0.0,
                # All IATs in microseconds
                "Flow IAT Mean": iat_mean,
                "Flow IAT Std": iat_std,
                "Flow IAT Max": iat_max,
                "Flow IAT Min": iat_min,
                "Fwd IAT Total": float(sum(fwd_iats_us)),
                "Fwd IAT Mean": fiat_mean,
                "Fwd IAT Std": fiat_std,
                "Fwd IAT Max": fiat_max,
                "Fwd IAT Min": fiat_min,
                "Bwd IAT Total": float(sum(bwd_iats_us)),
                "Bwd IAT Mean": biat_mean,
                "Bwd IAT Std": biat_std,
                "Bwd IAT Max": biat_max,
                "Bwd IAT Min": biat_min,
                "Min Packet Length": all_min,
                "Max Packet Length": all_max,
                "Packet Length Mean": all_mean,
                "Packet Length Std": all_std,
                "Packet Length Variance": all_std ** 2,
                "FIN Flag Count": float(state["flags"]["F"]),
                "SYN Flag Count": float(state["flags"]["S"]),
                "RST Flag Count": float(state["flags"]["R"]),
                "PSH Flag Count": float(state["flags"]["P"]),
                "ACK Flag Count": float(state["flags"]["A"]),
                "URG Flag Count": float(state["flags"]["U"]),
                "Average Packet Size": all_mean,
            }
        )

    return pd.DataFrame(rows)


def _scapy_packets_to_records(packets: Any) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for pkt in packets:
        if not pkt.haslayer("IP"):
            continue
        ip = pkt["IP"]
        src_port = 0
        dst_port = 0
        tcp_flags = ""
        if pkt.haslayer("TCP"):
            tcp = pkt["TCP"]
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            tcp_flags = str(tcp.flags)
        elif pkt.haslayer("UDP"):
            udp = pkt["UDP"]
            src_port = int(udp.sport)
            dst_port = int(udp.dport)
        records.append(
            {
                "timestamp": float(pkt.time),
                "src_ip": str(ip.src),
                "dst_ip": str(ip.dst),
                "src_port": src_port,
                "dst_port": dst_port,
                "proto": int(ip.proto),
                "length": int(len(pkt)),
                "tcp_flags": tcp_flags,
            }
        )
    return records


def run_cicflowmeter_pcap(
    pcap_path: str | Path,
    cmd_template: str,
    timeout: int = DEFAULT_SUBPROCESS_TIMEOUT,
) -> pd.DataFrame:
    """Invoke external CICFlowMeter without shell=True (safe for spaces in Windows paths)."""
    pcap = Path(pcap_path).resolve()
    if not pcap.exists():
        raise FileNotFoundError(f"PCAP file not found: {pcap}")

    with tempfile.TemporaryDirectory(prefix="cloud_ids_cfm_") as tmp_dir:
        out_dir = Path(tmp_dir)
        raw_tokens = shlex.split(cmd_template, posix=(os.name != "nt"))
        if not raw_tokens:
            raise CaptureUnavailableError("Empty --cicflowmeter-cmd provided.")

        cmd_args = [
            tok.replace("{input}", str(pcap)).replace("{output}", str(out_dir))
            for tok in raw_tokens
        ]
        if not any("{input}" in t for t in raw_tokens):
            cmd_args.append(str(pcap))
        if not any("{output}" in t for t in raw_tokens):
            cmd_args.append(str(out_dir))

        try:
            completed = subprocess.run(
                cmd_args,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError as exc:
            raise CaptureUnavailableError(
                f"CICFlowMeter executable not found: '{cmd_args[0]}'. "
                "Verify PATH or use --csv data/sample.csv as fallback."
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise CaptureUnavailableError(
                f"CICFlowMeter timed out after {timeout}s."
            ) from exc

        if completed.returncode != 0:
            raise CaptureUnavailableError(
                f"CICFlowMeter exited with code {completed.returncode}: {completed.stderr[:300]}"
            )

        csv_outputs = sorted(out_dir.glob("*.csv"))
        if not csv_outputs:
            raise CaptureUnavailableError("CICFlowMeter completed but produced no CSV output.")

        return pd.concat([pd.read_csv(p) for p in csv_outputs], ignore_index=True)


def extract_pcap_with_scapy(pcap_path: str | Path) -> pd.DataFrame:
    """Lazy-import Scapy to aggregate an offline .pcap into flow rows."""
    try:
        from scapy.all import rdpcap  # type: ignore[import-not-found]
    except ImportError as exc:
        raise CaptureUnavailableError(
            "Scapy is not installed. Install scapy or run: "
            "python capture/pcap_to_api.py --csv data/sample.csv --source replay"
        ) from exc

    packets = rdpcap(str(pcap_path))
    return aggregate_packet_records(_scapy_packets_to_records(packets))


def capture_live_with_scapy(
    interface: str,
    duration: int = 10,
    packet_count: int = 0,
) -> pd.DataFrame:
    """Lazy-import Scapy and sniff live interface traffic safely."""
    try:
        from scapy.all import sniff  # type: ignore[import-not-found]
    except ImportError as exc:
        raise CaptureUnavailableError(
            "Scapy is not installed (or Npcap is missing on Windows 11). "
            "Fallback: python capture/pcap_to_api.py --csv data/sample.csv --source replay"
        ) from exc

    try:
        packets = sniff(
            iface=interface,
            timeout=duration if duration > 0 else None,
            count=packet_count if packet_count > 0 else 0,
        )
    except (PermissionError, OSError, RuntimeError) as exc:
        raise CaptureUnavailableError(
            f"Live capture failed on interface '{interface}' ({exc}). "
            "Ensure Npcap is installed and run as Administrator/root, or fall back to: "
            "python capture/pcap_to_api.py --csv data/sample.csv --source replay"
        ) from exc

    return aggregate_packet_records(_scapy_packets_to_records(packets))


def send_flows_to_api(
    df: pd.DataFrame,
    *,
    api_url: str = DEFAULT_API_URL,
    source: str = "pcap",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    schema_path: str | Path | None = DEFAULT_SCHEMA_PATH,
    top_k: int = 5,
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Map flow columns, sanitize NaN/inf, and POST chunks to /predict/batch."""
    feature_cols = load_optional_feature_columns(schema_path)
    mapped_df, map_report = map_flow_columns(df, feature_columns=feature_cols)
    rows = sanitize_rows(mapped_df)

    client = IDSClient(api_url)
    total_sent = 0
    attack_count = 0
    persisted_alerts = 0

    for chunk in iter_chunks(rows, chunk_size=chunk_size):
        resp = client.predict_batch(chunk, source=source, top_k=top_k, timeout=timeout)
        total_sent += int(resp.get("total", len(chunk)))
        attack_count += int(resp.get("attack_count", 0))
        persisted_alerts += int(resp.get("persisted_alerts", 0))

    return {
        "total_sent": total_sent,
        "attack_count": attack_count,
        "persisted_alerts": persisted_alerts,
        "mapping": map_report,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Send PCAP / live / CICFlowMeter flows to CLOUD-IDS API.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--csv", type=Path, help="Path to CICFlowMeter CSV (or data/sample.csv fallback).")
    mode.add_argument("--pcap", type=Path, help="Path to offline .pcap file.")
    mode.add_argument("--live", type=str, help="Network interface name for live capture.")

    parser.add_argument("--cicflowmeter-cmd", type=str, default=None, help="Optional CICFlowMeter CLI command template using {input} and {output}.")
    parser.add_argument("--duration", type=int, default=10, help="Live capture duration in seconds.")
    parser.add_argument("--count", type=int, default=0, help="Live capture max packets (0 = unlimited until duration).")
    parser.add_argument("--api-url", type=str, default=DEFAULT_API_URL, help="FastAPI base URL.")
    parser.add_argument("--source", type=str, default=None, help="Alert source tag (defaults to pcap/live_capture/replay).")
    parser.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE, help="Batch size (1..500, default 50).")
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA_PATH, help="Optional path to models/feature_schema.json.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.csv is not None:
            df = pd.read_csv(args.csv)
            source = args.source or "replay"
        elif args.pcap is not None:
            source = args.source or "pcap"
            if args.cicflowmeter_cmd:
                df = run_cicflowmeter_pcap(args.pcap, args.cicflowmeter_cmd)
            else:
                df = extract_pcap_with_scapy(args.pcap)
        else:
            source = args.source or "live_capture"
            df = capture_live_with_scapy(args.live, duration=args.duration, packet_count=args.count)

        summary = send_flows_to_api(
            df,
            api_url=args.api_url,
            source=source,
            chunk_size=args.chunk_size,
            schema_path=args.schema,
        )
        print(
            f"Done: sent={summary['total_sent']}, "
            f"attacks={summary['attack_count']}, "
            f"persisted={summary['persisted_alerts']}"
        )
        if summary["mapping"]["schema_loaded"]:
            print(
                f"Column mapping: matched={summary['mapping']['matched']}, "
                f"aliased={len(summary['mapping']['mapped_via_alias'])}, "
                f"missing_imputed={len(summary['mapping']['missing_imputed'])}"
            )
        return 0
    except (CaptureUnavailableError, FileNotFoundError, httpx.HTTPError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        print("Guaranteed demo fallback: python capture/pcap_to_api.py --csv data/sample.csv --source replay", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
