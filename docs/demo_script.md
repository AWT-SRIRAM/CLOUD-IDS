# CLOUD-IDS — Live Demo Walkthrough Script

Use this step-by-step script for your project review / viva demo. Keep `data/sample.csv` ready as the guaranteed fallback.

---

## 0. Pre-Demo Checklist (5 minutes before)
- [ ] Run `pytest -v` once to verify everything is green.
- [ ] Confirm `models/best_model.joblib`, `models/feature_schema.json`, `models/model_metadata.json`, and `data/sample.csv` exist locally.
- [ ] Start local Ollama (`ollama list` shows `llama3.2:3b`) — or keep the deterministic fallback checkbox ready as backup.
- [ ] *(Online check)* Open the Hugging Face Space URL and Cloudflare Pages URL in browser tabs.

---

## 1. Local Core Demo (5–6 minutes)

### Terminal 1 — Start FastAPI Backend
```powershell
uvicorn api.main:app --reload
```
- Open `http://127.0.0.1:8000/health` and show:
  - `model_loaded: true`, `db_ready: true`, exact feature count and class list (`BENIGN = 0`).

### Terminal 2 — Start Streamlit Dashboard
```powershell
streamlit run dashboard/app.py
```
1. **Show CSV Replay:**
   - Open the **CSV Replay** expander, leave source on `data/sample.csv`, chunk size `50`.
   - Explain that `data/sample.csv` comes from **unseen raw test-split rows** and label columns are stripped before calling `POST /predict/batch`.
   - Click **Start Replay** and watch the progress bar update chunk by chunk.
2. **Show KPI Summary & Filters:**
   - Point out `Total Alerts`, `Critical / High`, `Medium / Low`, `Top Attack Family`, and the attack-family chart.
   - Filter by `CRITICAL` or `HIGH` to demonstrate indexed SQLite queries (`db/schema.sql`).
3. **Show SHAP Explainability & MITRE ATT&CK Mapping:**
   - Select a flagged alert (e.g., `DDoS` or `PortScan`).
   - Show the **MITRE ATT&CK badge** (e.g., `T1498` / `T1046`) and color-coded SHAP horizontal bar chart (`increases_risk` vs `decreases_risk`, explaining why `BENIGN` flips the risk direction).
4. **Show Grounded AI Incident Report (Local Ollama):**
   - Click **Generate AI Incident Report**.
   - Highlight the **5 fixed Markdown sections**, low temperature (`0.1`), anti-hallucination prompt rules, and the **Grounding check passed** badge verifying no invented IPs or CVEs.

---

## 2. Online Zero-Card Stack Demo (2 minutes)
1. Open the **GitHub Pages showcase** (`site/`) and walk through the architecture diagram and `[PENDING_REAL_METRICS]` → final test metrics.
2. Open the **Hugging Face Space** (`hf_space/`):
   - Note that tree-model and SHAP inference run on **CPU** (outside `@spaces.GPU`) with explicit `python_version: 3.11` and **no Ollama**.
   - Score one attack flow (JSON or small CSV) and confirm `d1_status: written to D1`.
3. Switch to the **Cloudflare Pages dashboard** (`frontend/`) and click **Refresh**:
   - Confirm the alert appears via the native `env.DB` Pages Function binding (zero DB credentials in browser, XSS-safe `textContent` rendering).

---

## 3. Live Packet Capture Demo (Optional / Backup)
- **If VM + CICFlowMeter ready:**
  ```powershell
  python capture/pcap_to_api.py --csv path\to\vm_flows.csv --source pcap
  ```
- **Guaranteed fallback if VM/Npcap isn't available:**
  ```powershell
  python capture/pcap_to_api.py --csv data/sample.csv --source replay
  ```
- *(Optional viva HTTPS link to local Streamlit + Ollama):*
  ```powershell
  cloudflared tunnel --url http://localhost:8501
  ```
