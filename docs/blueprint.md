# Machine Learning-Based Cloud Intrusion Detection System with LLM-Assisted Incident Reporting

## 1. Project Overview
`CLOUD-IDS` is an end-to-end network/cloud intrusion detection system (IDS) built on Windows 11 (16 GB RAM) using Google Antigravity with Gemini Pro. Development runs **phase by phase**—move to the next phase as soon as the current phase's exit check passes and is committed.

* **Core Deliverable (Phases 1–7):** Complete working local system (ML + SHAP + FastAPI + SQLite + Streamlit + local Ollama).
* **Online & Extended Layers (Phases 8–11):** Zero-card cloud deployment (**Hugging Face Spaces + Cloudflare D1 + Cloudflare Pages + GitHub Pages**), live packet capture, optional extensions, and final packaging.

---

## 2. System Architecture & Modules

| Layer | Module | What's Included | Tools & Stack |
|---|---|---|---|
| **Core** | Data Pipeline & Shared Preprocessing | Chunked inspection, cleaning, dropping identifiers and zero-variance columns, **train / validation / test split**, class-count checks, shared `src/preprocess.py` | Corrected CICIDS2017, Python, Pandas, NumPy |
| **Core** | ML & Experiment Tracking | Model training, **model selection on validation set**, **single final evaluation on test set**, experiment logging, saving best tree model | Random Forest, XGBoost (*LightGBM optional — omit unless approved by guide*), MLflow, Google Colab |
| **Core** | Explainability | Feature-level attributions saved alongside the best tree model | SHAP |
| **Core** | Backend API & Local Storage | Local scoring and alert endpoints importing `src/preprocess.py`, shared SQLite schema (`db/schema.sql`), automated API tests | FastAPI, SQLite (local) |
| **Core** | Local Dashboard & Replay | Alert view, severity labels, SHAP breakdown, CSV replay using `data/sample.csv` | Streamlit (local) |
| **Core** | AI Incident Reporting | Fixed-template incident summaries generated from structured alerts | Local Ollama |
| **Deployment** | Online ML Engine | Always-online SHAP-only inference UI writing alerts over HTTPS port 443 | Hugging Face Spaces (**Gradio ZeroGPU**) |
| **Deployment** | Online Database | Serverless SQLite database reusing `db/schema.sql` with indexed alert queries | **Cloudflare D1** (Free tier) |
| **Deployment** | Live Web Frontend | Interactive web dashboard querying D1 natively via Pages Functions | **Cloudflare Pages** + Pages Functions |
| **Deployment** | Project Showcase & Live Tunnel | Static project/metrics site (zero secrets); optional local HTTPS tunnel for live Ollama viva demo | **GitHub Pages** (`site/`); Cloudflare Quick Tunnel (`cloudflared`) |
| **Live Capture** | Network Capture | VM normal/scan traffic tests and flow extraction into the local API (with CSV replay fallback) | **Same CICFlowMeter version that produced the corrected CICIDS2017 dataset**, `pcap`-to-API script |
| **Optional** | Extensions | Deep-learning benchmark, push alerts, attack categorization | 1D-CNN (Colab), Telegram, MITRE mapping, LightGBM (optional) |

---

## 3. Component Specifications & Engineering Rules

* **Data Splitting & Evaluation Hygiene:** Load corrected CICIDS2017 in chunks to stay within 16 GB RAM. Split into **train, validation, and test** sets. Tune and pick the winning model strictly on the **validation set** (recall and F1), and run the **test set once** for final reported metrics.
* **Shared Preprocessing (`src/preprocess.py`):** All feature cleaning, column dropping (identifiers and zero-variance columns), type casting, and feature ordering live in `src/preprocess.py`. Training notebooks, local FastAPI, and the Hugging Face Gradio app all import this module so features never drift.
* **Model Scope:** Core benchmarks are **Random Forest** and **XGBoost** in Google Colab logged with MLflow. **LightGBM is optional**—leave it out unless confirmed with your guide. Deploy the single best tree model.
* **Explainability (SHAP):** Save SHAP artifacts with the model so every alert includes human-readable feature reasons verified against security behavior.
* **Sample Data & `.gitignore`:** Keep `data/raw/` and `data/processed/` gitignored. Store the small demo replay file at **`data/sample.csv`** (tracked in Git) so replay works on any clone.
* **Model Artifact Deployment:** `models/*` is excluded in `.gitignore`. For Phase 8, either **upload the final model directly to the Hugging Face Space**, or **add an explicit `.gitignore` exception** (e.g., `!models/best_model.joblib`) for the single small final model.
* **Shared SQLite Schema (`db/schema.sql`):** Define the `alerts` table once with indexes on `created_at` and `severity` for both local SQLite and Cloudflare D1 (free tier: 5M reads/day, 100k writes/day, 500 MB per DB).
* **Online Stack Integration (Zero Credit Card):**
  * **Hugging Face Spaces (`hf_space/`):** Gradio ZeroGPU Space (SHAP-only mode—no Ollama). Keep tree-model and SHAP inference outside `@spaces.GPU` so CPU inference does not burn the 5-min/day GPU quota. Explicitly set `python_version` in `hf_space/README.md`. Write alerts to **Cloudflare D1** over HTTPS port 443 via the D1 REST API using a scoped token stored in **HF Space Secrets**.
  * **Cloudflare Pages + Functions (`frontend/`):** Lightweight dashboard reading `/api/alerts` via a native D1 Pages Function binding—zero Cloudflare credentials in client code.
  * **GitHub Pages (`site/`):** Pure static showcase (architecture, metrics, links to Cloudflare Pages and HF Space) deployed via GitHub Actions from the public `CLOUD-IDS` repo. Zero secrets.
  * **Local Viva Stack:** `FastAPI` + `SQLite` + `Streamlit` + local `Ollama` (fixed template). Expose temporarily over HTTPS with `cloudflared tunnel --url http://localhost:8501` if needed.
* **Live Capture Consistency:** Use the **exact same CICFlowMeter version** that produced the corrected CICIDS2017 dataset, keeping `data/sample.csv` replay as the guaranteed demo fallback.

---

## 4. Repository Structure

```text
CLOUD-IDS/
├── AGENTS.md                  # Antigravity rules and phase-by-phase workflow
├── README.md                  # Setup guide, architecture overview, live links
├── .gitignore                 # Ignores data/raw/, data/processed/, models/*, secrets, local DBs
├── .github/
│   └── workflows/             # CI tests + GitHub Pages deploy for site/
├── docs/
│   ├── blueprint.md           # This master blueprint and build flow
│   ├── demo_script.md         # Live demo walkthrough script
│   └── report_notes.md        # Methodology, metrics, and figures for final report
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
│   ├── 02_ml_training.ipynb   # Random Forest, XGBoost (+ optional LightGBM), MLflow (Colab)
│   ├── 03_shap_analysis.ipynb # SHAP verification and saved explanation artifacts
│   └── 04_cnn_benchmark.ipynb # Optional 1D-CNN benchmark (Colab)
├── models/                    # Saved best tree model (gitignored by default; optional exception)
├── api/
│   ├── main.py                # Local FastAPI endpoints importing src/preprocess.py
│   ├── database.py            # Local SQLite / Cloudflare D1 REST API client
│   └── reporter.py            # Local Ollama fixed-template incident report generator
├── dashboard/
│   └── app.py                 # Local Streamlit UI: alerts, severity, SHAP view, CSV replay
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

## 5. Phase-by-Phase Build Flow (Move Immediately When Ready)

| Phase | Focus | Gemini builds | You do | Exit Check (Move On When...) | Model |
|---|---|---|---|---|---|
| **1** | Setup | Folders, `README.md`, `.gitignore`, `AGENTS.md`, `db/schema.sql` stub | First commit; verify HF account (>30 days, verified email) | Clean `git status`, pushed to `CLOUD-IDS` | Lighter |
| **2** | Data | `01_data_cleaning.ipynb`, `src/preprocess.py`, `data/sample.csv` | Download corrected CICIDS2017, check class counts | Clean train/val/test splits + `data/sample.csv` ready | Stronger |
| **3** | ML | `02_ml_training.ipynb` (RF, XGBoost, MLflow) | Run in Colab, compare validation recall & F1 | Best model selected on validation set | Stronger |
| **4** | Explainability | `03_shap_analysis.ipynb`, saved model, single test-set eval | Sanity-check SHAP reasons against attack types | Final test metrics recorded & model saved | Stronger |
| **5** | API | FastAPI (`src/preprocess.py`), local SQLite (`db/schema.sql`), tests | Send test records, run `pytest` | All API & preprocessing tests pass | Stronger |
| **6** | Local UI | Streamlit dashboard, `data/sample.csv` replay, severity labels | Run end-to-end local replay demo | Alerts + SHAP render cleanly in browser | Lighter |
| **7** | AI Report | Local Ollama fixed-template reporter | Verify generated reports against raw alerts | **Core milestone complete** (full local viva demo works) | Stronger |
| **8** | Online Stack | `hf_space/` (Gradio + D1 REST), `frontend/` (CF Pages + D1), `site/` (GH Pages) | Create D1 DB, apply `db/schema.sql`, set HF secrets, deploy | All 3 live URLs work & alert written from HF appears on CF Pages | Stronger |
| **9** | Live Capture | `capture/pcap_to_api.py` (matching CICFlowMeter version) | Test normal & scan traffic from VM | Live flow hits API and logs an alert | Stronger |
| **10** | Extras *(Optional)* | 1D-CNN notebook, Telegram alerts, MITRE mapping | Re-test core after each addition | Core + online demo still pass untouched | Mixed |
| **11** | Finish | Final `README.md`, `demo_script.md`, `site/` metrics update | Project report, backup video, two rehearsals | Ready for submission and viva | Lighter |

**Loop for every phase:** `plan → approve → build → run exit check → commit → immediately start next phase.`
