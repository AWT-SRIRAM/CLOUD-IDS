# CLOUD-IDS — Machine Learning-Based Cloud Intrusion Detection System with LLM-Assisted Incident Reporting

An end-to-end network/cloud intrusion detection system (IDS) built on Windows 11 (16 GB RAM). Phases 1–7 deliver a self-contained **local core** (FastAPI + SQLite + Streamlit + SHAP + MITRE ATT&CK + local Ollama), Phases 8–10 add a **zero-card online architecture** (**Hugging Face Spaces** + **Cloudflare D1** + **Cloudflare Workers** + **GitHub Pages**), and Wave 1 adds production-minded L1 SOC workflows (**input-completeness guard**, **curated MITRE playbooks**, **5-minute burst deduplication**, **per-alert pipeline traces**, **passcode-protected analyst verdicts with live FPR**, **`.md`/`.html` report exports**, **prompt-injection tests**, **`Live (10s)` auto-polling + SVG timeline**, and a **live flow streamer**).

See [docs/blueprint.md](docs/blueprint.md), [docs/demo_script.md](docs/demo_script.md), and [docs/report_notes.md](docs/report_notes.md) for full details.

---

## Online Architecture & Live Links

```text
Live Stream / CSV / Single Flow
              │
              ▼
Hugging Face Space (XGBoost + TreeSHAP + MITRE + Playbooks + Gemini on CPU)
              │  (HTTPS 443 / parameterized D1 REST API + burst dedup)
              ▼
        Cloudflare D1 (cloud-ids-db — 15 columns, indexed)
              ▲
              │  (Native env.DB binding — zero credentials in browser)
Cloudflare Workers + Static Assets ──▶ Live SOC Dashboard (Light/Dark, Live 10s)
```

*(**GitHub Pages** hosts `site/` as the static academic showcase linking to both live apps — zero secrets.)*

| Platform | Role | Live URL |
|---|---|---|
| **Hugging Face Spaces** | Online ML + SHAP + Gemini engine (`hf_space/`, Gradio `6.34.0`, Python `3.12`, CPU-only outside `@spaces.GPU`) | https://huggingface.co/spaces/sriiiii7777/cloud-ids-db |
| **Cloudflare D1** | Serverless SQLite alert DB reusing `db/schema.sql` (`cloud-ids-db`) | _Internal binding / REST API_ |
| **Cloudflare Workers** | Live SOC dashboard (`frontend/`, native `env.DB` binding, `ANALYST_API_KEY` verdict lock) | https://cloud-ids.tgbsri2006.workers.dev/ |
| **GitHub Pages** | Static showcase & metrics site (`site/`, zero secrets) | https://awt-sriram.github.io/CLOUD-IDS/ |

---

## Final Model Metrics *(Distrinet Corrected CICIDS2017 — single test evaluation)*

| Metric | Value |
|---|---|
| Dataset | Distrinet Corrected CICIDS2017 (`2,097,671` rows after dedup; 77 features, 25 classes) |
| Winning Model (selected on `val.csv`) | **XGBoost** (`4.35 MB`, `210.6s` on T4 GPU) |
| Test Binary Recall (`BENIGN` vs `ATTACK`) | **99.99%** (`66,460 / 66,468` attacks caught; only `8` FN) |
| Test Binary Precision / F1 / FPR | **96.89%** / **98.41%** / **0.86%** |
| Test ROC-AUC / PR-AUC | **99.97%** / **99.88%** |
| Test Multiclass Macro F1 / Weighted F1 | **85.90%** / **99.32%** |
| Global Top 5 SHAP Features | `Flow IAT Min`, `Flow Packets/s`, `Flow IAT Mean`, `Flow Duration`, `Fwd Packets/s` |

---

## Local Setup (Windows 11, 16 GB RAM)

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install local dependencies
pip install -r requirements.txt

# 3. Optional: copy env template
copy .env.example .env

# 4. Run full offline test suite (63 tests — no dataset, model, Ollama, or D1 required)
python -m pytest -v
```

### Data & Training Workflow (Notebooks 01–04)
1. Download the Distrinet corrected CICIDS2017 CSVs into `data/raw/`.
2. Run [notebooks/01_data_cleaning.ipynb](notebooks/01_data_cleaning.ipynb) locally → generates `data/processed/{train,val,test}.csv`, `models/feature_schema.json`, and `data/sample.csv`.
3. Upload `data/processed/{train,val,test}.csv` + `models/feature_schema.json` to Google Drive and run [notebooks/02_ml_training.ipynb](notebooks/02_ml_training.ipynb) in Colab (selects winning model strictly on `val.csv`).
4. Run [notebooks/03_shap_analysis.ipynb](notebooks/03_shap_analysis.ipynb) **once** on `test.csv` → updates `models/model_metadata.json`, saves `models/shap_summary.json` and `docs/figures/*.png`.
5. Optional: run [notebooks/04_cnn_benchmark.ipynb](notebooks/04_cnn_benchmark.ipynb) on `train.csv`/`val.csv` only to benchmark a PyTorch 1D-CNN against the winning tree model.

### Running the Local Core Demo (FastAPI + Streamlit + Ollama)
```powershell
# Terminal 1 — FastAPI backend (loads model & TreeExplainer once at startup)
uvicorn api.main:app --reload

# Terminal 2 — Local Streamlit dashboard & CSV replay
streamlit run dashboard/app.py

# Terminal 3 (optional) — Pull lightweight Ollama model for on-demand incident reports
ollama pull llama3.2:3b

# Optional temporary HTTPS demo link to the local viva stack
cloudflared tunnel --url http://localhost:8501
```

### Live Flow Streaming Demo (HF Space or Local API)
```powershell
# Preview the curated 15-flow mix (benign + diverse attacks + intentional repeats)
python capture/stream_demo.py --dry-run

# Stream live to HF Space every 5s (triggers burst folding x2 -> x3 & skips duplicate Gemini calls)
python capture/stream_demo.py --target hf --interval 5 --limit 15

# Stream live to local FastAPI
python capture/stream_demo.py --target local --interval 2 --limit 15
```

### Live Packet Capture & Guaranteed Replay Fallback
```powershell
# Recommended: CICFlowMeter CSV exported by the matching CICFlowMeter version
python capture/pcap_to_api.py --csv path\to\vm_flows.csv --source pcap

# Optional external CICFlowMeter invocation (safe list-based shell=False execution)
python capture/pcap_to_api.py --pcap path\to\vm.pcap --cicflowmeter-cmd "cicflowmeter -f {input} -c {output}/flows.csv" --source pcap

# Optional live interface capture (requires scapy + Npcap + admin shell)
python capture/pcap_to_api.py --live "Ethernet" --duration 15 --source live_capture

# Guaranteed demo fallback
python capture/pcap_to_api.py --csv data/sample.csv --source replay
```

### Deploying the Zero-Card Online Stack (Phase 8)
```powershell
# 1. Sync shared modules + model artifacts into hf_space/ (gitignored on GitHub)
python hf_space/sync_shared.py

# 2. Push hf_space/ to your Hugging Face Space (set CF_ACCOUNT_ID, CF_D1_DATABASE_ID, CF_API_TOKEN in Space Secrets)
# 3. Create Cloudflare D1 DB, apply db/schema.sql, replace database_id in frontend/wrangler.toml, deploy frontend/ to Cloudflare Pages
# 4. Enable GitHub Pages (Source: GitHub Actions) for .github/workflows/pages.yml
```

---

## Repository Structure

```text
CLOUD-IDS/
├── AGENTS.md                  # Engineering rules & phase workflow
├── README.md                  # Setup guide, architecture, and live links
├── .env.example               # Local & optional integration env placeholders (no secrets)
├── .github/workflows/         # CI pytest + GitHub Pages deploy for site/
├── db/
│   ├── schema.sql             # Shared SQLite / Cloudflare D1 schema + indexes (15 columns)
│   └── migrate_wave1.sql      # Additive non-destructive migration for existing DBs
├── docs/                      # Blueprint, demo script, and report notes
├── src/
│   ├── preprocess.py          # Shared cleaning, median imputation & input-completeness guard
│   ├── explain.py             # Shared CPU-safe SHAP TreeExplainer helper
│   ├── mitre.py               # Static MITRE ATT&CK technique lookup
│   └── playbooks.py           # Curated deterministic MITRE remediation playbooks
├── api/
│   ├── main.py                # Local FastAPI scoring, alerts, verdicts & report endpoints
│   ├── database.py            # Thread-safe SQLite layer + burst dedup + live FPR stats
│   ├── severity.py            # Shared severity tier classifier
│   ├── reporter.py            # Local Ollama fixed-template reporter + grounding/injection checks
│   ├── gemini_reporter.py     # Opt-in Gemini REST API reporter (HTTPS 443, x-goog-api-key)
│   ├── d1_client.py           # Parameterized Cloudflare D1 HTTPS REST client + burst dedup
│   └── notifier.py            # Optional Telegram notifier (HIGH/CRITICAL only)
├── dashboard/                 # Local Streamlit UI + httpx API client + CSV replay
├── hf_space/                  # Standalone Gradio ZeroGPU Space (CPU SHAP + plots + Gemini + D1)
├── frontend/                  # Cloudflare Workers SOC dashboard + native D1 APIs + verdict lock
├── site/                      # Static GitHub Pages academic showcase (zero secrets)
├── capture/                   # Live stream demo + PCAP / CICFlowMeter CSV-to-API pipeline
├── notebooks/                 # 01 clean, 02 ML, 03 SHAP/test eval, 04 optional 1D-CNN
└── tests/                     # 63 offline automated pytest tests (incl. prompt-injection suite)
```

---

## Optional Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `IDS_API_URL` | `http://127.0.0.1:8000` | FastAPI URL used by Streamlit & capture CLI |
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | Local Ollama endpoint |
| `OLLAMA_MODEL` | `llama3.2:3b` | Local Ollama model (16 GB RAM friendly) |
| `CF_ACCOUNT_ID` / `CF_D1_DATABASE_ID` / `CF_API_TOKEN` | _(unset)_ | Cloudflare D1 REST write secrets (HF Space Secrets) |
| `GEMINI_API_KEY` | _(unset)_ | Optional free Google AI Studio key for live AI reports (HF Space Secrets) |
| `GEMINI_MODEL` | `gemini-3.5-flash-lite` | Optional Gemini model override |
| `GEMINI_MAX_REPORTS_PER_BATCH` | `5` | Max `HIGH`/`CRITICAL` AI reports generated per CSV upload |
| `ANALYST_API_KEY` | _(unset)_ | Cloudflare Worker secret protecting `POST /api/alerts/:id/verdict` (`HTTP 401`) |
| `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` | _(unset)_ | Optional Telegram alerts for `HIGH`/`CRITICAL` |
