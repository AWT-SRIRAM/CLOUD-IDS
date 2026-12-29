# Machine Learning-Based Cloud Intrusion Detection System with LLM-Assisted Incident Reporting

## 1. Project Overview
This project (`CLOUD-IDS`) builds an end-to-end network/cloud intrusion detection system (IDS) on a Windows 11 (16 GB RAM) setup using Google Antigravity with Gemini Pro. It is structured as a self-contained **core local system** (Weeks 1–7) delivering a complete demonstrable application, followed by a **zero-card online architecture** using **Hugging Face Spaces**, **Cloudflare D1**, **Cloudflare Pages**, and **GitHub Pages**, plus **live packet capture** and **optional extensions** (Weeks 8–12).

---

## 2. System Architecture & Modules

| Layer | Module | What's Included | Tools & Stack |
|---|---|---|---|
| **Core** | Data Pipeline & Shared Preprocessing | Chunked inspection, cleaning, dropping identifiers and zero-variance columns, **train / validation / test split**, class-count checks, shared `src/preprocess.py` | Corrected CICIDS2017, Python, Pandas, NumPy |
| **Core** | ML & Experiment Tracking | Model training, **model selection on the validation set**, **single final evaluation on the test set**, experiment logging, saving the best tree model | Random Forest, XGBoost (*LightGBM optional — omit unless approved by guide*), MLflow, Google Colab |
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

## 3. Component Specifications & Key Engineering Rules

* **Data Splitting & Evaluation Hygiene:** Load the corrected CICIDS2017 dataset in chunks to stay within 16 GB RAM. Split into **train, validation, and test** sets. Tune and select the winning model strictly on the **validation set** (comparing recall and F1), and run the **test set once** at the end for final reported metrics.
* **Shared Preprocessing (`src/preprocess.py`):** All feature cleaning, column dropping (identifiers and zero-variance columns), type casting, and feature ordering live in `src/preprocess.py`. Training notebooks, the local FastAPI service, and the Hugging Face Gradio app all import this module so training and serving features never drift.
* **Model Scope (Slides Alignment):** Core benchmarks are **Random Forest** and **XGBoost** in Google Colab logged with MLflow. **LightGBM is optional**—leave it out unless you confirm it with your guide so the codebase matches your slides. Deploy the single best tree model.
* **Explainability (SHAP):** Package SHAP artifacts with the saved model so every flagged alert includes human-readable feature reasons, manually sanity-checked against security behavior.
* **Sample Data & `.gitignore` Handling:** Keep `data/raw/` and `data/processed/` gitignored. Store the small demo replay file at **`data/sample.csv`** (tracked in Git) so CSV replay works cleanly on any clone.
* **Model Artifact Deployment Strategy:** Because `models/` is excluded in `.gitignore`, a clean Git clone will not contain the trained model. For Week 8, use one of two options:
  1. **Upload the trained model directly** to the Hugging Face Space repository, **or**
  2. **Commit the single small final model file** as an explicit `.gitignore` exception (e.g., `!models/best_model.joblib`).
* **Shared SQLite Schema (`db/schema.sql`) for Local SQLite & Cloudflare D1:** Define the `alerts` table once in `db/schema.sql` with indexes on `created_at` and `severity` so Cloudflare D1 queries stay fast and well within the free daily row-read cap (5M reads/day, 100k writes/day, 500 MB per DB).
* **Online Stack Integration (Zero Credit Card):**
  * **Hugging Face Spaces (`hf_space/`):** Deploy a **Gradio** wrapper on a **ZeroGPU** Space (SHAP-only mode—no Ollama). Keep tree-model and SHAP inference outside `@spaces.GPU` so CPU inference does not burn the 5-minute/day GPU quota. Explicitly set `python_version` in `hf_space/README.md` (avoid EOL `3.10`). Write flagged alerts to **Cloudflare D1** over HTTPS port 443 using the D1 REST API (`POST /accounts/{account_id}/d1/database/{database_id}/query`) with a scoped D1 Write API Token stored in **HF Space Secrets**.
  * **Cloudflare Pages + Pages Functions (`frontend/`):** Build a lightweight HTML/CSS/JS (or React) dashboard hosted on **Cloudflare Pages**. Bind the **Cloudflare D1** database to **Pages Functions** (`frontend/functions/api/alerts.js`) so the frontend fetches alerts and severity summaries from `/api/alerts` without exposing any Cloudflare tokens to the browser.
  * **GitHub Pages (`site/`):** Host a pure static project showcase (architecture diagram, dataset summary, validation/test metrics charts, viva links to Cloudflare Pages and Hugging Face Spaces) deployed via GitHub Actions from the public `CLOUD-IDS` repo. Never place secrets or backend logic in `site/`.
  * **Local Full Viva Stack:** Run `FastAPI` + local `SQLite` + `Streamlit` + local `Ollama` (fixed prompt template verified against raw alerts). If an examiner needs a temporary online HTTPS URL for the local Ollama stack, run `cloudflared tunnel --url http://localhost:8501`.
* **Live Packet Capture Consistency:** Use the **exact same CICFlowMeter version** that generated the corrected CICIDS2017 dataset to extract flows from VM normal and scan traffic. Keep `data/sample.csv` replay as the guaranteed fallback for demos.

---

## 4. Repository Structure

```text
CLOUD-IDS/
├── AGENTS.md                  # Antigravity agent rules and phase-by-phase workflow
├── README.md                  # Setup guide, architecture overview, and live links
├── .gitignore                 # Ignores data/raw/, data/processed/, models/*, secrets, local DBs
├── .github/
│   └── workflows/             # CI tests + GitHub Pages deploy for site/
├── docs/
│   ├── blueprint.md           # This master project blueprint and 12-week plan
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

## 5. 12-Week Execution Timeline

| Week | Phase | Gemini builds | You do | Model |
|---|---|---|---|---|
| 1 | Approval and setup | Folders, README, `.gitignore`, `AGENTS.md`, `db/schema.sql` stub | Get guide approval, verify HF account (>30 days, email verified), first commit | Lighter |
| 2 | Data | Cleaning and splitting notebook, `src/preprocess.py` | Download corrected CICIDS2017, check class counts | Stronger |
| 3 | ML | Random Forest, XGBoost, MLflow | Run in Colab, compare recall and F1 on validation set | Stronger |
| 4 | Explainability | SHAP, saved best model, single test-set evaluation | Check the reasons make sense | Stronger |
| 5 | API | FastAPI (using `src/preprocess.py`), SQLite (`db/schema.sql`), tests | Send test records | Stronger |
| 6 | Dashboard | Local Streamlit UI, `data/sample.csv` replay, severity | Run the full local demo | Lighter |
| 7 | AI report | Ollama fixed template | Verify reports against alerts | Stronger |
| 8 | Online deploy | `hf_space/` (Gradio ZeroGPU + D1 REST), `frontend/` (Cloudflare Pages + D1 binding), `site/` (GitHub Pages) | Create D1 DB, apply `db/schema.sql`, set HF Space secrets, deploy & test all 3 URLs | Stronger |
| 9 | Live capture | `pcap`-to-API script (matching CICFlowMeter version) | Set up VM, test normal and scan traffic | Stronger |
| 10–11 | Extras | 1D-CNN, Telegram, MITRE mapping | Confirm the core still works | Mixed |
| 12 | Finish | README, demo script, `site/` metrics update | Report, backup video, two rehearsals | Lighter |

**Workflow for every phase:** plan → approve → build → run → explain → commit.
**Minimum for review:** Weeks 1–7 deliver a complete working local project. Weeks 8–12 add the Cloudflare D1 + Cloudflare Pages + Hugging Face Spaces + GitHub Pages deployment, live capture, and optional extras on top.
