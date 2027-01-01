# CLOUD-IDS — Live Demo Walkthrough Script

Step-by-step script for your project review / viva demo (total: ~6–8 minutes). Live cloud URLs are the primary showstopper; local FastAPI + Streamlit + Ollama serves as the offline backup.

---

## 0. Pre-Demo Checklist (5 minutes before)
- [ ] Confirm all 3 live URLs load cleanly:
  - **Live Dashboard:** https://cloud-ids.tgbsri2006.workers.dev/
  - **Scoring Engine (HF Space):** https://huggingface.co/spaces/sriiiii7777/cloud-ids-db
  - **Showcase Site:** https://awt-sriram.github.io/CLOUD-IDS/
- [ ] Have your `ANALYST_API_KEY` passcode handy (never display it on screen or in slides).
- [ ] Confirm `data/sample.csv` exists locally (`S:\PROJECTS\LLM IDS\data\sample.csv`).
- [ ] Optional offline backup: `python -m pytest -v` (`63` tests) and `ollama list` (`llama3.2:3b`).

---

## 1. Live Cloud Stack Demo (4–5 minutes — Primary)

### A. Static Showcase (`https://awt-sriram.github.io/CLOUD-IDS/`)
1. Briefly walk through the 4-step decoupled architecture (`HF Space → Cloudflare D1 → Workers → Web Dashboard`).
2. Highlight the **final unseen test metrics** (`314,651` flows, **99.99% recall**, only **8 FN**, **0.86% FPR**, **99.97% ROC-AUC**).
3. Show the **Global SHAP Importance** and **Binary Confusion Matrix** plots, then click **Live Dashboard**.

### B. Live Alert Console (`https://cloud-ids.tgbsri2006.workers.dev/`)
1. Show the **5 KPI cards** (`Total Alerts`, `Critical / High`, `Medium / Low`, `Top Attack`, `Measured FPR`) and point out **`310` alerts / `313` total events** (proof of burst folding).
2. Walk through the charts: **Alerts Over Time** (stacked SVG timeline), **Severity Breakdown**, **Top Attack Families**, and **MITRE Tactics**.
3. Walk through **Alert `#310` (`FTP - Patator`)** in the 3-step Alert Inspector:
   - **1. What Was Detected:** `100%` confidence, **`70/100 (flow-only)`** evidence score (honest about missing IPs/ports).
   - **2. Why It Was Flagged:** SHAP horizontal bars (`raises risk` / `lowers risk`) + curated **`Playbook · T1110`** (`L2 Review`, 3 steps).
   - **3. AI Report & Next Steps:** Plain-English 5-section report + **6-step `Pipeline Trace`** (`validation → ml_score → shap → mitre_playbook → llm_report → d1_write`) + **`Download .md`** / **`Download .html`** buttons.
4. Click **`#301 DoS Hulk` (`×3`)** and **`#305 Bot`** to show:
   - Burst deduplication (`×3`, skipping duplicate Gemini calls).
   - Graceful degradation (`#305` shows **`llm_report: FAILED`** cleanly on a temporary `HTTP 503` while detection, SHAP, MITRE, and D1 write all succeeded).
5. Show the **quick filter pills** (`CRITICAL`, `MEDIUM`, **`With AI Report`**) and **Light / Dark mode** toggle.

### C. Protected Analyst Mode (30 seconds)
1. Click **`Unlock Analyst Mode`**, enter your passcode (stored in `sessionStorage` only — unauthenticated `POST` returns `HTTP 401`).
2. Mark 1 alert (`Confirm Attack` or `False Positive`) and point out **`Measured FPR`** updating live!

### D. Real-Time Flow Streaming Demo (~75 seconds — Showstopper)
1. Turn **`Live (10s)`** ON in the dashboard header (note it is **OFF by default**, pauses when the tab is hidden, and auto-stops after **10 minutes** to protect free-tier quotas).
2. In PowerShell inside `S:\PROJECTS\LLM IDS`, run:
   ```powershell
   python capture/stream_demo.py --target hf --interval 5 --limit 15
   ```
3. Watch new alerts **pulse at the top of the table**, **`DoS Hulk` fold `×2 → ×3`**, and the **Alerts Over Time** chart climb live. *(Note: `--dry-run` previews the exact 15-flow mix safely without calling the API.)*

### E. Hugging Face Space (`https://huggingface.co/spaces/sriiiii7777/cloud-ids-db`)
- Show `Single Flow` (mention sparse inputs like `{"test": "ping"}` are rejected cleanly at `< 20%` valid features) and `Batch CSV` (SHAP/Severity/Attack matplotlib charts + `Download JSON`).

---

## 2. Offline Local Core Demo (Optional Backup — 3 minutes)
```powershell
# Terminal 1 — FastAPI backend
uvicorn api.main:app --reload

# Terminal 2 — Streamlit dashboard
streamlit run dashboard/app.py
```
- Show `/health`, replay `data/sample.csv`, inspect SHAP + MITRE, and generate an offline **Ollama (`llama3.2:3b`)** incident report with grounding checks (no internet required).
- Optional temporary HTTPS link to local Streamlit:
  ```powershell
  cloudflared tunnel --url http://localhost:8501
  ```
- Optional live local packet capture (requires VM/Npcap + Scapy or Dockerized DistriNet CICFlowMeter):
  ```powershell
  python capture/pcap_to_api.py --csv path\to\vm_flows.csv --source pcap
  ```
