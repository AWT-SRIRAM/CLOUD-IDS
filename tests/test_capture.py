"""Mocked offline unit tests for Phase 9 capture pipeline (no Npcap/admin required)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import numpy as np
import pandas as pd
import pytest

from capture.column_mapper import load_optional_feature_columns, map_flow_columns
from capture.pcap_to_api import (
    CaptureUnavailableError,
    aggregate_packet_records,
    capture_live_with_scapy,
    run_cicflowmeter_pcap,
    send_flows_to_api,
)


def test_map_flow_columns_without_schema() -> None:
    df = pd.DataFrame(
        {
            "Flow Byts/s": [100.0, 200.0],
            "Tot Fwd Pkts": [3, 4],
            "Label": ["BENIGN", "DDoS"],
        }
    )
    mapped, report = map_flow_columns(df, feature_columns=None)
    assert report["schema_loaded"] is False
    assert "Flow Bytes/s" in mapped.columns
    assert "Total Fwd Packets" in mapped.columns
    assert "Label" not in mapped.columns
    assert len(report["mapped_via_alias"]) == 2


def test_map_flow_columns_with_schema_reports_missing() -> None:
    df = pd.DataFrame({"Flow Byts/s": [123.0], "Flow Duration": [5000.0], "label_binary": [1]})
    schema_cols = ["Flow Duration", "Flow Bytes/s", "SYN Flag Count"]
    mapped, report = map_flow_columns(df, feature_columns=schema_cols)
    assert report["schema_loaded"] is True
    assert report["matched"] == 2
    assert report["missing_imputed"] == ["SYN Flag Count"]
    assert "label_binary" not in mapped.columns


def test_load_optional_feature_columns_missing_returns_none(tmp_path: Path) -> None:
    assert load_optional_feature_columns(tmp_path / "does_not_exist.json") is None


def test_aggregate_packet_records_microseconds_and_per_second_rates() -> None:
    # 3 packets spanning exactly 2.0 seconds (t = 10.0, 10.5, 12.0)
    pkts = [
        {"timestamp": 10.0, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 5000, "dst_port": 80, "proto": 6, "length": 100, "tcp_flags": "S"},
        {"timestamp": 10.5, "src_ip": "10.0.0.2", "dst_ip": "10.0.0.1", "src_port": 80, "dst_port": 5000, "proto": 6, "length": 200, "tcp_flags": "SA"},
        {"timestamp": 12.0, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 5000, "dst_port": 80, "proto": 6, "length": 300, "tcp_flags": "A"},
    ]
    df = aggregate_packet_records(pkts)
    assert len(df) == 1
    row = df.iloc[0]

    # Duration and IATs MUST be in microseconds
    assert row["Flow Duration"] == pytest.approx(2_000_000.0)
    assert row["Flow IAT Min"] == pytest.approx(500_000.0)
    assert row["Flow IAT Max"] == pytest.approx(1_500_000.0)
    assert row["Flow IAT Mean"] == pytest.approx(1_000_000.0)
    assert row["Fwd IAT Total"] == pytest.approx(2_000_000.0)

    # Rates MUST remain in per-second units (600 bytes / 2s = 300 B/s; 3 pkts / 2s = 1.5 pkt/s)
    assert row["Flow Bytes/s"] == pytest.approx(300.0)
    assert row["Flow Packets/s"] == pytest.approx(1.5)
    assert row["SYN Flag Count"] == 2.0
    assert row["ACK Flag Count"] == 2.0


def test_send_flows_to_api_chunks_and_sanitizes(monkeypatch: pytest.MonkeyPatch) -> None:
    df = pd.DataFrame(
        {
            "Flow Byts/s": [100.0, np.nan, np.inf] * 25,  # 75 rows -> chunks of 50 + 25
            "Label": ["BENIGN"] * 75,
        }
    )
    calls = []

    def fake_predict_batch(self, flows, *, source, top_k, timeout):
        calls.append({"len": len(flows), "source": source, "timeout": timeout, "first": flows[0]})
        return {"total": len(flows), "attack_count": 1, "persisted_alerts": 1}

    monkeypatch.setattr("dashboard.api_client.IDSClient.predict_batch", fake_predict_batch)
    summary = send_flows_to_api(df, source="pcap", schema_path=None)

    assert [c["len"] for c in calls] == [50, 25]
    assert all(c["source"] == "pcap" for c in calls)
    assert all(c["timeout"] == 60.0 for c in calls)
    assert "Flow Bytes/s" in calls[0]["first"]
    assert "Label" not in calls[0]["first"]
    assert summary["total_sent"] == 75
    assert summary["attack_count"] == 2


def test_run_cicflowmeter_pcap_uses_shell_false(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pcap_file = tmp_path / "sample with spaces.pcap"
    pcap_file.write_bytes(b"fake-pcap")
    captured = {}

    def fake_run(args, shell, capture_output, text, timeout, check):
        captured["args"] = args
        captured["shell"] = shell
        captured["timeout"] = timeout
        # Simulate CICFlowMeter writing a CSV into the output directory (last arg)
        out_dir = Path(args[-1])
        pd.DataFrame({"Flow Duration": [1000.0]}).to_csv(out_dir / "out.csv", index=False)
        res = MagicMock()
        res.returncode = 0
        res.stderr = ""
        return res

    monkeypatch.setattr("capture.pcap_to_api.subprocess.run", fake_run)
    out_df = run_cicflowmeter_pcap(pcap_file, "cicflowmeter -f {input} -c {output}")
    assert captured["shell"] is False
    assert isinstance(captured["args"], list)
    assert len(out_df) == 1


def test_live_capture_handles_missing_scapy_gracefully(monkeypatch: pytest.MonkeyPatch) -> None:
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name.startswith("scapy"):
            raise ImportError("no scapy installed")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(CaptureUnavailableError, match="data/sample.csv"):
        capture_live_with_scapy("Ethernet", duration=5)
