"""Offline unit tests for capture/stream_demo.py and burst-duplicate Gemini skip."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pandas as pd
import pytest

from api.d1_client import (
    D1_FIND_RECENT_ALERT_SQL,
    D1_FOLD_ALERT_SQL,
    find_recent_alert_d1,
    insert_alert_d1,
)
from capture.stream_demo import (
    _parse_gradio_sse,
    build_curated_stream,
    main as stream_main,
)


def _make_sample_df() -> pd.DataFrame:
    return pd.DataFrame(
        [
            {"Flow Duration": 100.0, "Flow Bytes/s": 10.0, "Label": "BENIGN"},
            {"Flow Duration": 120.0, "Flow Bytes/s": float("nan"), "Label": "BENIGN"},
            {"Flow Duration": 1.0, "Flow Bytes/s": 9000.0, "Label": "DoS Hulk"},
            {"Flow Duration": 5.0, "Flow Bytes/s": 500.0, "Label": "PortScan"},
            {"Flow Duration": 2.0, "Flow Bytes/s": float("inf"), "Label": "Bot"},
            {"Flow Duration": 3.0, "Flow Bytes/s": 700.0, "Label": "FTP - Patator"},
        ]
    )


def test_build_curated_stream_mixes_benign_attacks_and_repeats() -> None:
    stream = build_curated_stream(_make_sample_df(), limit=10)
    assert len(stream) == 10
    labels = [s["expected_label"] for s in stream]
    assert "BENIGN" in labels
    assert "DoS Hulk" in labels
    assert sum(1 for s in stream if s["is_repeat"]) >= 3
    # Label column stripped & NaN/Inf sanitized to None
    for s in stream:
        assert "Label" not in s["features"]
        json.dumps(s["features"], allow_nan=False)


def test_parse_gradio_sse_complete_and_error() -> None:
    summary = {"predicted_label": "DoS Hulk", "severity": "HIGH", "d1_status": "folded (burst)"}
    sse = f"event: generating\ndata: null\n\nevent: complete\ndata: {json.dumps([json.dumps(summary), None, None, ''])}\n\n"
    parsed = _parse_gradio_sse(sse)
    assert parsed["predicted_label"] == "DoS Hulk"
    assert parsed["d1_status"] == "folded (burst)"

    with pytest.raises(RuntimeError, match="Gradio Space error"):
        _parse_gradio_sse("event: error\ndata: BOOM\n\n")


def test_stream_demo_dry_run_exits_cleanly(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    csv_path = tmp_path / "mini.csv"
    _make_sample_df().to_csv(csv_path, index=False)
    rc = stream_main(["--sample", str(csv_path), "--limit", "6", "--interval", "5", "--dry-run"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "6 flow(s)" in out
    assert "[repeat]" in out


def test_find_recent_alert_d1_and_known_recent_id_skips_extra_select(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CF_ACCOUNT_ID", "acct")
    monkeypatch.setenv("CF_D1_DATABASE_ID", "db")
    monkeypatch.setenv("CF_API_TOKEN", "tok")

    sqls: list[str] = []

    def fake_post(url: str, headers: dict, json: dict, timeout: float):
        sqls.append(json["sql"])
        m = MagicMock()
        m.status_code = 200
        if json["sql"] == D1_FIND_RECENT_ALERT_SQL:
            m.json.return_value = {"success": True, "result": [{"results": [{"id": 55, "repeat_count": 2}]}]}
        else:
            m.json.return_value = {"success": True, "result": [{"meta": {"changes": 1}}]}
        return m

    monkeypatch.setattr("api.d1_client.httpx.post", fake_post)
    found = find_recent_alert_d1(predicted_label="DoS Hulk", severity="HIGH", source="hf_space")
    assert found["ok"] is True
    assert found["alert_id"] == 55
    assert found["repeat_count"] == 2

    # When caller passes known_recent_id, insert_alert_d1 folds directly (no duplicate SELECT)
    sqls.clear()
    res = insert_alert_d1(
        predicted_label="DoS Hulk",
        confidence=0.99,
        severity="HIGH",
        shap_reasons=[],
        source="hf_space",
        known_recent_id=55,
    )
    assert res["ok"] is True
    assert res["folded"] is True
    assert sqls == [D1_FOLD_ALERT_SQL]
