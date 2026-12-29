# CLOUD-IDS — Machine Learning-Based Cloud Intrusion Detection System with LLM-Assisted Incident Reporting

An end-to-end network/cloud intrusion detection system (IDS) built on Windows 11 (16 GB RAM). Weeks 1–7 deliver a complete self-contained **local core** (FastAPI + SQLite + Streamlit + SHAP + local Ollama), and Weeks 8–12 add a **zero-card online architecture** (**Hugging Face Spaces** + **Cloudflare D1** + **Cloudflare Pages** + **GitHub Pages**), live packet capture, and optional extensions.

See [docs/blueprint.md](docs/blueprint.md) for the full project blueprint and [AGENTS.md](AGENTS.md) for engineering rules and the phase workflow.

---

## Online Architecture & Live Links *(populated in Week 8)*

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
│   ├── demo_script.md         # Live demo walkthrough script (Week 12)
│   └── report_notes.md        # Methodology, metrics, and figures (Week 12)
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

> Placeholder — run commands will be expanded as each module is built in Weeks 2–7.

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install local dependencies
pip install -r requirements.txt
```

For an on-demand HTTPS URL during a local viva demo with Ollama (Week 8):

```powershell
cloudflared tunnel --url http://localhost:8501
```

---

## 12-Week Execution Timeline

| Week | Phase | Build | You Do |
|---|---|---|---|
| 1 | Approval and setup | Folders, README, `.gitignore`, `AGENTS.md`, `db/schema.sql` stub | Get guide approval, verify HF account (>30 days, email verified), first commit |
| 2 | Data | Cleaning & splitting notebook, `src/preprocess.py` | Download corrected CICIDS2017, check class counts |
| 3 | ML | Random Forest, XGBoost, MLflow | Run in Colab, compare recall and F1 on validation set |
| 4 | Explainability | SHAP, saved best model, single test-set evaluation | Check that explanations make sense |
| 5 | API | FastAPI (using `src/preprocess.py`), SQLite (`db/schema.sql`), tests | Send test records |
| 6 | Dashboard | Local Streamlit UI, `data/sample.csv` replay, severity | Run the full local demo |
| 7 | AI report | Ollama fixed template | Verify reports against alerts |
| 8 | Online deploy | `hf_space/` (Gradio ZeroGPU + D1 REST), `frontend/` (Cloudflare Pages + D1 binding), `site/` (GitHub Pages) | Create D1 DB, apply `db/schema.sql`, set HF secrets, test all 3 URLs |
| 9 | Live capture | `pcap`-to-API script (matching CICFlowMeter version) | Set up VM, test normal and scan traffic |
| 10–11 | Extras | 1D-CNN, Telegram, MITRE mapping | Confirm the core still works |
| 12 | Finish | README, demo script, `site/` metrics update | Report, backup video, two rehearsals |

**Workflow for every phase:** plan → approve → build → run → explain → commit & push.
