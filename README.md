# CLOUD-IDS — Machine Learning-Based Cloud Intrusion Detection System with LLM-Assisted Incident Reporting

An end-to-end network/cloud intrusion detection system (IDS) built on Windows 11 (16 GB RAM). Development runs **phase by phase** using explicit exit checks: Phases 1–7 deliver a complete self-contained **local core** (FastAPI + SQLite + Streamlit + SHAP + local Ollama), and Phases 8–11 add a **zero-card online architecture** (**Hugging Face Spaces** + **Cloudflare D1** + **Cloudflare Pages** + **GitHub Pages**), live packet capture, optional extensions, and final packaging.

See [docs/blueprint.md](docs/blueprint.md) for the full project blueprint and [AGENTS.md](AGENTS.md) for engineering rules and the phase workflow.

---

## Online Architecture & Live Links *(populated in Phase 8)*

```text
Hugging Face Space (ML + SHAP) ──(HTTPS 443 / D1 REST API)──▶ Cloudflare D1
                                                                   ▲
Cloudflare Pages Frontend ◀──(Native D1 Binding)── Pages Functions ┘
```

*(**GitHub Pages** hosts `site/` as the static academic showcase linking to both live apps.)*

| Platform | Role | Live URL |
|---|---|---|
| **Hugging Face Spaces** | Online ML + SHAP engine (`hf_space/`, Gradio ZeroGPU) | _TBD_ |
| **Cloudflare D1** | Serverless SQLite alert DB reusing `db/schema.sql` | _Internal binding / REST API_ |
| **Cloudflare Pages** | Live web dashboard (`frontend/` + native D1 Functions) | _TBD_ |
| **GitHub Pages** | Static showcase & metrics site (`site/`, zero secrets) | _TBD_ |

---

## System Architecture

| Layer | Module | What's Included | Tools & Stack |
|---|---|---|---|
| **Core** | Data Pipeline & Shared Preprocessing | Chunked inspection, cleaning, identifier/zero-variance drops, train/val/test split, shared `src/preprocess.py` | Corrected CICIDS2017, Python, Pandas, NumPy |
| **Core** | ML & Experiment Tracking | Model training, validation-set selection, single final test-set evaluation, MLflow logging | Random Forest, XGBoost *(LightGBM optional)*, MLflow, Google Colab |
| **Core** | Explainability | Feature-level attributions saved alongside the best tree model | SHAP |
| **Core** | Backend API & Local Storage | Local scoring/alert endpoints importing `src/preprocess.py`, shared `db/schema.sql`, automated tests | FastAPI, SQLite (local) |
| **Core** | Local Dashboard & Replay | Alert view, severity labels, SHAP breakdown, CSV replay (`data/sample.csv`) | Streamlit (local) |
| **Core** | AI Incident Reporting | Fixed-template incident summaries from structured alerts | Local Ollama |
| **Deployment** | Online ML Engine | Always-online SHAP-only inference UI writing alerts over HTTPS port 443 | Hugging Face Spaces (**Gradio ZeroGPU**) |
| **Deployment** | Online Database | Serverless SQLite DB reusing `db/schema.sql` with indexed alert queries | **Cloudflare D1** (Free tier) |
| **Deployment** | Live Web Frontend | Interactive web dashboard querying D1 natively via Pages Functions | **Cloudflare Pages** + Pages Functions |
| **Deployment** | Project Showcase & Live Tunnel | Static project/metrics site (zero secrets); optional local HTTPS tunnel for live Ollama viva demo | **GitHub Pages** (`site/`); Cloudflare Quick Tunnel (`cloudflared`) |
| **Live Capture** | Network Capture | VM normal/scan traffic tests and flow extraction into the local API | Matching CICFlowMeter version, `pcap`-to-API script |
| **Optional** | Extensions | Deep-learning benchmark, push alerts, attack categorization | 1D-CNN (Colab), Telegram, MITRE mapping, LightGBM (optional) |

---

## Repository Structure

```text
CLOUD-IDS/
├── AGENTS.md                  # Agent rules and phase-by-phase workflow
├── README.md                  # Setup guide, architecture overview, and live links
├── .gitignore                 # Ignores raw/processed data, models/*, secrets, local DBs
├── .github/
│   └── workflows/             # CI tests + GitHub Pages deploy for site/
├── docs/
│   ├── blueprint.md           # Master project blueprint and 12-week plan
│   ├── demo_script.md         # Live demo walkthrough script (Phase 11)
│   └── report_notes.md        # Methodology, metrics, and figures (Phase 11)
├── db/
│   └── schema.sql             # Shared SQLite / Cloudflare D1 schema + indexes
├── data/
│   ├── sample.csv             # Small tracked CSV for dashboard replay mode
│   ├── raw/                   # Corrected CICIDS2017 CSVs (gitignored)
│   └── processed/             # Cleaned train/val/test splits (gitignored)
├── src/
│   └── preprocess.py          # Shared preprocessing (notebooks, FastAPI, HF Space)
├── notebooks/
│   ├── 01_data_cleaning.ipynb # Chunked inspection, cleaning, train/val/test split
│   ├── 02_ml_training.ipynb   # Random Forest, XGBoost (+ optional LightGBM), MLflow
│   ├── 03_shap_analysis.ipynb # SHAP verification and saved explanation artifacts
│   └── 04_cnn_benchmark.ipynb # Optional 1D-CNN benchmark (Colab)
├── models/                    # Saved best tree model (gitignored by default)
├── api/
│   ├── main.py                # Local FastAPI endpoints importing src/preprocess.py
│   ├── database.py            # Local SQLite / Cloudflare D1 REST API client
│   └── reporter.py            # Local Ollama fixed-template incident report generator
├── dashboard/
│   └── app.py                 # Local Streamlit UI: alerts, severity, SHAP, CSV replay
├── hf_space/
│   ├── README.md              # HF Space YAML frontmatter (sdk: gradio, explicit python_version)
│   ├── app.py                 # Gradio ZeroGPU demo (CPU inference, SHAP-only, D1 REST write)
│   └── requirements.txt       # Slim dependencies for Hugging Face Space
├── frontend/                  # Cloudflare Pages live web dashboard
│   ├── index.html             # Alert dashboard UI (reads /api/alerts, links to HF Space)
│   ├── functions/
│   │   └── api/
│   │       └── alerts.js      # Cloudflare Pages Function bound natively to D1
│   └── wrangler.toml          # Cloudflare Pages + D1 binding config (IDs only, no secrets)
├── site/                      # Static project showcase for GitHub Pages (zero secrets)
├── capture/
│   └── pcap_to_api.py         # Live pcap-to-flow API sender (matching CICFlowMeter version)
├── extras/                    # Optional Telegram notifier and MITRE mapper
├── tests/                     # Automated API and preprocessing tests
└── requirements.txt           # Local Python dependencies
```

---

## Local Setup (Windows 11)

> Placeholder — run commands will be expanded as each module is built in Phases 2–7.

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install local dependencies
pip install -r requirements.txt
```

For an on-demand HTTPS URL during a local viva demo with Ollama (Phase 8):

```powershell
cloudflared tunnel --url http://localhost:8501
```

---

## Phase-by-Phase Build Flow

| Phase | Focus | Build | You Do | Exit Check (Move On When...) |
|---|---|---|---|---|
| **1** | Setup | Folders, `README.md`, `.gitignore`, `AGENTS.md`, `db/schema.sql` stub | First commit; verify HF account (>30 days, verified email) | Clean `git status`, pushed to `CLOUD-IDS` |
| **2** | Data | `01_data_cleaning.ipynb`, `src/preprocess.py`, `data/sample.csv` | Download corrected CICIDS2017, check class counts | Clean train/val/test splits + `data/sample.csv` ready |
| **3** | ML | `02_ml_training.ipynb` (RF, XGBoost, MLflow) | Run in Colab, compare validation recall & F1 | Best model selected on validation set |
| **4** | Explainability | `03_shap_analysis.ipynb`, saved model, single test-set eval | Sanity-check SHAP reasons against attack types | Final test metrics recorded & model saved |
| **5** | API | FastAPI (`src/preprocess.py`), local SQLite (`db/schema.sql`), tests | Send test records, run `pytest` | All API & preprocessing tests pass |
| **6** | Local UI | Streamlit dashboard, `data/sample.csv` replay, severity labels | Run end-to-end local replay demo | Alerts + SHAP render cleanly in browser |
| **7** | AI Report | Local Ollama fixed-template reporter | Verify generated reports against raw alerts | **Core milestone complete** (full local viva demo works) |
| **8** | Online Stack | `hf_space/` (Gradio + D1 REST), `frontend/` (CF Pages + D1), `site/` (GH Pages) | Create D1 DB, apply `db/schema.sql`, set HF secrets, deploy | All 3 live URLs work & alert written from HF appears on CF Pages |
| **9** | Live Capture | `capture/pcap_to_api.py` (matching CICFlowMeter version) | Test normal & scan traffic from VM | Live flow hits API and logs an alert |
| **10** | Extras *(Optional)* | 1D-CNN notebook, Telegram alerts, MITRE mapping | Re-test core after each addition | Core + online demo still pass untouched |
| **11** | Finish | Final `README.md`, `demo_script.md`, `site/` metrics update | Project report, backup video, two rehearsals | Ready for submission and viva |

**Loop for every phase:** `plan → approve → build → run exit check → commit & push → immediately start next phase.`
