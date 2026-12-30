"""Local Streamlit dashboard & CSV replay UI for CLOUD-IDS (Phase 6).

Calls the local FastAPI backend (IDS_API_URL, default http://127.0.0.1:8000)
so ML/SHAP stay strictly inside the API process.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import altair as alt
import httpx
import pandas as pd
import streamlit as st

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dashboard.api_client import (  # noqa: E402
    DEFAULT_API_URL,
    DEFAULT_CHUNK_SIZE,
    MAX_CHUNK_SIZE,
    IDSClient,
    iter_chunks,
    sanitize_rows,
)

SAMPLE_CSV_PATH = REPO_ROOT / "data" / "sample.csv"
SEVERITY_OPTIONS = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH": "#ea580c",
    "MEDIUM": "#d97706",
    "LOW": "#2563eb",
    "INFO": "#16a34a",
}

st.set_page_config(
    page_title="CLOUD-IDS — Local Alert Dashboard",
    page_icon="🛡️",
    layout="wide",
)


def _format_shap_chart(shap_items: list[dict[str, Any]]) -> alt.Chart:
    df = pd.DataFrame(shap_items)
    df["risk_label"] = df["risk_effect"].map(
        {
            "increases_risk": "Increases Risk",
            "decreases_risk": "Decreases Risk",
        }
    ).fillna("Neutral")
    color_scale = alt.Scale(
        domain=["Increases Risk", "Decreases Risk"],
        range=["#dc2626", "#16a34a"],
    )
    return (
        alt.Chart(df)
        .mark_bar()
        .encode(
            x=alt.X("shap_value:Q", title="SHAP Value (Contribution to Predicted Class)"),
            y=alt.Y("feature:N", sort=alt.SortField("shap_value", order="descending"), title="Feature"),
            color=alt.Color("risk_label:N", scale=color_scale, title="Risk Effect"),
            tooltip=["feature", "value", "shap_value", "direction", "risk_effect"],
        )
        .properties(height=max(200, len(df) * 38))
    )


def _run_replay(client: IDSClient, df: pd.DataFrame, chunk_size: int, source: str) -> None:
    rows = sanitize_rows(df)
    if not rows:
        st.warning("No rows found to replay.")
        return

    chunks = list(iter_chunks(rows, chunk_size=chunk_size))
    progress = st.progress(0.0, text=f"Sending 0 / {len(rows)} flows...")
    total_scored = 0
    total_attacks = 0
    total_persisted = 0

    try:
        for idx, chunk in enumerate(chunks, start=1):
            resp = client.predict_batch(chunk, source=source, timeout=60.0)
            total_scored += int(resp.get("total", len(chunk)))
            total_attacks += int(resp.get("attack_count", 0))
            total_persisted += int(resp.get("persisted_alerts", 0))
            frac = idx / len(chunks)
            progress.progress(
                frac,
                text=f"Chunk {idx}/{len(chunks)} — {total_scored} / {len(rows)} flows scored ({total_attacks} attacks)",
            )
    except httpx.HTTPError as exc:
        st.error(f"Replay failed calling FastAPI: {exc}")
        return

    st.success(
        f"Replay complete: **{total_scored}** flows scored, "
        f"**{total_attacks}** attacks detected, **{total_persisted}** alerts persisted."
    )


def main() -> None:
    st.title("🛡️ CLOUD-IDS — Local Alert Dashboard")
    st.caption("Powered by FastAPI + shared preprocessing + SHAP explainability (Phase 6)")

    # --- Sidebar ---
    with st.sidebar:
        st.header("Connection & Filters")
        api_url = st.text_input("FastAPI URL", value=DEFAULT_API_URL)
        client = IDSClient(api_url)

        health: dict[str, Any] | None = None
        try:
            health = client.check_health()
        except httpx.HTTPError as exc:
            st.error(f"API unreachable: {exc}")

        if health is not None:
            if health.get("model_loaded"):
                st.success(f"API Online — `{health.get('model_name')}`")
                st.caption(
                    f"Features: {health.get('num_features')} | "
                    f"Classes: {len(health.get('classes', []))} | "
                    f"DB ready: {health.get('db_ready')}"
                )
            else:
                st.warning(f"API Degraded — model not loaded.\n\n{health.get('error', '')}")

        st.divider()
        severity_filter = st.selectbox("Filter Severity", options=SEVERITY_OPTIONS, index=0)
        alert_limit = st.slider("Max Alerts Shown", min_value=10, max_value=500, value=100, step=10)
        if st.button("Refresh Dashboard", use_container_width=True):
            st.rerun()

    if health is None:
        st.info(
            "Start the local FastAPI backend in another terminal:\n\n"
            "```powershell\n"
            "uvicorn api.main:app --reload\n"
            "```"
        )
        return

    # --- KPI Summary ---
    stats = {"total_alerts": 0, "by_severity": {}, "by_label": {}}
    try:
        stats = client.get_stats()
    except httpx.HTTPError as exc:
        st.warning(f"Could not fetch /stats: {exc}")

    by_sev: dict[str, int] = stats.get("by_severity", {})
    by_lbl: dict[str, int] = stats.get("by_label", {})
    top_label = next(iter(by_lbl.keys()), "—")
    crit_high = int(by_sev.get("CRITICAL", 0)) + int(by_sev.get("HIGH", 0))
    med_low = int(by_sev.get("MEDIUM", 0)) + int(by_sev.get("LOW", 0))

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Alerts", f"{int(stats.get('total_alerts', 0)):,}")
    c2.metric("Critical / High", f"{crit_high:,}")
    c3.metric("Medium / Low", f"{med_low:,}")
    c4.metric("Top Attack Family", top_label)

    if by_lbl:
        lbl_df = pd.DataFrame(
            [{"label": k, "count": v} for k, v in by_lbl.items()]
        )
        lbl_chart = (
            alt.Chart(lbl_df)
            .mark_bar(color="#2563eb")
            .encode(
                x=alt.X("count:Q", title="Alert Count"),
                y=alt.Y("label:N", sort="-x", title="Attack Family"),
                tooltip=["label", "count"],
            )
            .properties(height=max(160, len(lbl_df) * 32))
        )
        st.altair_chart(lbl_chart, use_container_width=True)

    st.divider()

    # --- CSV Replay ---
    with st.expander("CSV Replay (Send Flows to `POST /predict/batch`)", expanded=False):
        r1, r2, r3 = st.columns([2, 1, 1])
        replay_mode = r1.radio(
            "Input source",
            options=["Use data/sample.csv", "Upload CSV file"],
            horizontal=True,
        )
        chunk_size = int(
            r2.number_input(
                "Chunk size",
                min_value=1,
                max_value=MAX_CHUNK_SIZE,
                value=DEFAULT_CHUNK_SIZE,
                step=10,
            )
        )
        source_tag = r3.text_input(
            "Source tag",
            value="replay" if replay_mode == "Use data/sample.csv" else "upload",
        )

        replay_df: pd.DataFrame | None = None
        if replay_mode == "Use data/sample.csv":
            if SAMPLE_CSV_PATH.exists():
                replay_df = pd.read_csv(SAMPLE_CSV_PATH)
                st.caption(f"Loaded `{SAMPLE_CSV_PATH.name}` ({len(replay_df):,} rows). Label columns are stripped before sending.")
            else:
                st.info("`data/sample.csv` not found yet. Run `notebooks/01_data_cleaning.ipynb` or upload a CSV file.")
        else:
            uploaded = st.file_uploader("Upload flow CSV", type=["csv"])
            if uploaded is not None:
                replay_df = pd.read_csv(uploaded)
                st.caption(f"Loaded `{uploaded.name}` ({len(replay_df):,} rows). Label columns are stripped before sending.")

        disabled = replay_df is None or not health.get("model_loaded", False)
        if st.button("Start Replay", type="primary", disabled=disabled):
            assert replay_df is not None
            _run_replay(client, replay_df, chunk_size=chunk_size, source=source_tag)
            st.rerun()

    # --- Alerts Table & Detail Inspector ---
    st.subheader("Flagged Alerts")
    alerts: list[dict[str, Any]] = []
    try:
        alerts_resp = client.list_alerts(limit=alert_limit, severity=severity_filter)
        alerts = list(alerts_resp.get("alerts", []))
    except httpx.HTTPError as exc:
        st.error(f"Could not fetch /alerts: {exc}")
        return

    if not alerts:
        st.info("No alerts stored yet matching the current filter. Replay a CSV above to generate alerts.")
        return

    table_rows = [
        {
            "id": a["id"],
            "created_at": a["created_at"],
            "severity": a["severity"],
            "predicted_label": a["predicted_label"],
            "confidence": round(float(a["confidence"]), 4),
            "source": a["source"],
            "has_report": bool(a.get("report_text")),
        }
        for a in alerts
    ]
    st.dataframe(pd.DataFrame(table_rows), use_container_width=True, hide_index=True)

    # Alert detail & SHAP breakdown
    st.subheader("Alert Detail & SHAP Attribution")
    options = {
        f"#{a['id']} — {a['severity']} | {a['predicted_label']} ({float(a['confidence']):.2%})": a
        for a in alerts
    }
    selected_key = st.selectbox("Select an alert to inspect", options=list(options.keys()))
    selected = options[selected_key]

    sev_color = SEVERITY_COLORS.get(str(selected["severity"]).upper(), "#64748b")
    st.markdown(
        f"**Alert `#{selected['id']}`** &nbsp;|&nbsp; "
        f"<span style='color:{sev_color}; font-weight:700'>{selected['severity']}</span> &nbsp;|&nbsp; "
        f"**Class:** `{selected['predicted_label']}` &nbsp;|&nbsp; "
        f"**Confidence:** `{float(selected['confidence']):.2%}` &nbsp;|&nbsp; "
        f"**Source:** `{selected['source']}` &nbsp;|&nbsp; "
        f"**Time:** `{selected['created_at']}`",
        unsafe_allow_html=True,
    )
    mitre = selected.get("mitre")
    if isinstance(mitre, dict) and mitre.get("technique_id"):
        st.caption(
            f"MITRE ATT&CK: **[{mitre['technique_id']}]({mitre.get('url', '')})** — "
            f"{mitre.get('technique_name', '')} *(Tactic: {mitre.get('tactic', '')})*"
        )

    shap_items = selected.get("shap") or []
    if shap_items:
        st.altair_chart(_format_shap_chart(shap_items), use_container_width=True)
        with st.expander("Raw SHAP Attribution Table", expanded=False):
            st.dataframe(pd.DataFrame(shap_items), use_container_width=True, hide_index=True)
    else:
        st.info("No SHAP attribution data attached to this alert.")

    # Phase 7 Ollama Incident Report section
    st.subheader("AI Incident Report (Ollama)")
    alert_id = int(selected["id"])
    grounding_key = f"report_grounding_{alert_id}"

    rc1, rc2 = st.columns([2, 1])
    use_fallback = rc2.checkbox(
        "Use offline template fallback",
        value=False,
        help="Uses deterministic template when local Ollama is stopped.",
    )
    btn_label = "Regenerate AI Incident Report" if selected.get("report_text") else "Generate AI Incident Report"
    if rc1.button(btn_label, key=f"gen_report_{alert_id}"):
        with st.spinner("Generating grounded incident report..."):
            try:
                res = client.generate_report(
                    alert_id,
                    force=bool(selected.get("report_text")),
                    use_fallback=use_fallback,
                )
                st.session_state[grounding_key] = {
                    "grounding_passed": res.get("grounding_passed", True),
                    "grounding_warnings": res.get("grounding_warnings", []),
                    "generator": res.get("generator", "unknown"),
                }
                st.rerun()
            except httpx.HTTPStatusError as exc:
                detail = exc.response.text
                try:
                    detail = exc.response.json().get("detail", detail)
                except ValueError:
                    pass
                st.error(f"Report generation failed ({exc.response.status_code}): {detail}")
            except httpx.HTTPError as exc:
                st.error(f"Could not reach FastAPI report endpoint: {exc}")

    report_text = selected.get("report_text")
    if report_text:
        g_info = st.session_state.get(grounding_key)
        if g_info is not None:
            if g_info["grounding_passed"]:
                st.success(f"Grounding check passed (`{g_info['generator']}`) — all required sections and alert fields verified.")
            else:
                warn_text = "; ".join(g_info["grounding_warnings"])
                st.warning(f"Grounding check warnings (`{g_info['generator']}`): {warn_text}")
        st.markdown(report_text)
    else:
        st.info("No incident report generated for this alert yet. Click **Generate AI Incident Report** above.")


if __name__ == "__main__":
    main()
