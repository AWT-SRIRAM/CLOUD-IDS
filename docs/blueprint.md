# Machine Learning-Based Cloud Intrusion Detection System with LLM-Assisted Incident Reporting

## 1. Project Overview
This project builds an end-to-end network/cloud intrusion detection system (IDS) on a Windows 11 (16 GB RAM) setup using Google Antigravity with Gemini Pro. It is structured as a self-contained **core system** (Weeks 1–7) delivering a complete local application, followed by a **no-billing-card online deployment** using Hugging Face Spaces, Supabase, GitHub Pages / Cloudflare Pages, and Cloudflare Quick Tunnel, plus **live packet capture** and **optional extensions** (Weeks 8–12).

---

## 2. System Architecture & Modules

| Layer | Module | What's Included | Tools & Stack |
|---|---|---|---|
| **Core** | Data Pipeline & Shared Preprocessing | Chunked inspection, cleaning, dropping identifiers and zero-variance columns, **train / validation / test split**, class-count checks, shared `src/preprocess.py` | Corrected CICIDS2017, Python, Pandas, NumPy |
| **Core** | ML & Experiment Tracking | Model training, **model selection on the validation set**, **single final evaluation on the test set**, experiment logging, saving the best tree model | Random Forest, XGBoost (*LightGBM optional — omit unless approved by guide*), MLflow, Google Colab |
| **Core** | Explainability | Feature-level attributions saved alongside the best tree model | SHAP |
| **Core** | Backend API & Storage | Local scoring and alert endpoints importing `src/preprocess.py`, persistence layer, automated API tests | FastAPI, SQLite (local), Supabase HTTPS API (online) |
| **Core** | Local Dashboard & Replay | Alert view, severity labels, SHAP breakdown, CSV replay using `data/sample.csv` | Streamlit (local) |
| **Core** | AI Incident Reporting | Fixed-template incident summaries generated from structured alerts | Local Ollama |
| **Deployment** | Public Demo & Persistence | Always-online inference UI (SHAP-only mode), alert storage over HTTPS, no credit card required | Hugging Face Spaces (**Gradio ZeroGPU**), Supabase (free tier, HTTPS/`supabase-py`) |
| **Deployment** | Static Showcase & Live Tunnel | Public landing page/docs viewer with zero secrets; on-demand HTTPS URL for local viva demo | GitHub Pages or Cloudflare Pages (static); Cloudflare Quick Tunnel (`cloudflared`) |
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
  1. **Upload the trained model directly** to the Hugging Face Space repository (separate from GitHub if desired), **or**
  2. **Commit the single small final model file** as an explicit `.gitignore` exception (e.g., `!models/best_model.joblib`).
* **Local Stack vs. Online Hosted Mode:**
  * **Local (Full Viva Demo):** Run `FastAPI` + `SQLite` + `Streamlit` + local `Ollama` (fixed prompt template for incident reports verified against raw alerts). If an examiner needs a temporary online HTTPS link to the local stack, expose the local port using `cloudflared tunnel --url http://localhost:8501` (or port `8000` for API tests). Note: Quick Tunnels have a random URL per run, do not support SSE, and close when your terminal stops. Use `--allowed-mail` only for browser access (`cloudflared` 2026.9.2+), never for non-interactive API clients.
  * **Always-Online (Zero-Card Public Link):** Deploy a **Gradio** wrapper (`hf_space/app.py`) on a **Hugging Face ZeroGPU Space** (SHAP-only mode—no Ollama). Because Hugging Face restricts free personal accounts to Gradio ZeroGPU (and Docker/Streamlit Spaces require PRO), **keep tree-model and SHAP inference outside `@spaces.GPU`** so CPU inference does not burn the 5-minute/day GPU quota. Explicitly set `python_version` (do not rely on the default `3.10`, which is EOL). Do **not** store SQLite on Spaces (ephemeral disk wipes on restart/sleep).
* **Database Connectivity (`Supabase` over HTTPS):** Store online flagged alerts in **Supabase** (free tier). Because Hugging Face Spaces block outbound non-web ports (including Postgres `5432`), always connect from `hf_space/` via the **Supabase HTTPS REST API (`supabase-py` / PostgREST on port 443)**. Keep all Supabase keys in **Hugging Face Space Secrets**—never in GitHub Pages or Cloudflare Pages. Free Supabase projects pause after 7 days of inactivity, so open/resume the project a day before every review.
* **Static Project Site (`GitHub Pages` / `Cloudflare Pages`):** Host only static HTML/CSS/JS—project overview, architecture diagram, metrics charts, and a link to the live Hugging Face Space. Never put backend logic, database credentials, or API keys in `site/`. Use GitHub Pages (public repo, via GitHub Actions) or Cloudflare Pages (20,000 files / 25 MiB per asset max).
* **Live Packet Capture Consistency:** Use the **exact same CICFlowMeter version** that generated the corrected CICIDS2017 dataset to extract flows from VM normal and scan traffic. Keep `data/sample.csv` replay as the guaranteed fallback for demos.

---

## 4. Repository Structure

```text
cloud-ids-project/
├── AGENTS.md                  # Antigravity agent rules and phase-by-phase workflow
├── README.md                  # Setup guide, architecture overview, and live links
├── .gitignore                 # Ignores data/raw/, data/processed/, models/*, secrets, local DBs
├── .github/
│   └── workflows/             # CI tests + static site deploy (GitHub Pages)
├── docs/
│   ├── blueprint.md           # This master project blueprint and 12-week plan
│   ├── demo_script.md         # Live demo walkthrough script
│   └── report_notes.md        # Methodology, metrics, and figures for final report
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
│   ├── database.py            # SQLite (local) / Supabase HTTPS REST (online) layer
│   └── reporter.py            # Local Ollama fixed-template incident report generator
├── dashboard/
│   └── app.py                 # Local Streamlit UI: alerts, severity, SHAP view, CSV replay
├── hf_space/
│   ├── README.md              # HF Space YAML frontmatter (sdk: gradio, explicit python_version)
│   ├── app.py                 # Gradio ZeroGPU demo (CPU inference, SHAP-only, Supabase HTTPS)
│   └── requirements.txt       # Slim dependencies for Hugging Face Space
├── site/                      # Static showcase page for GitHub Pages / Cloudflare Pages (no secrets)
├── capture/
│   └── pcap_to_api.py         # Live pcap-to-flow API sender (matching CICFlowMeter version)
├── extras/                    # Optional Telegram notifier and MITRE mapper
├── tests/                     # Automated API and preprocessing tests
├── Dockerfile                 # Optional local/Cloud Run container image (not used on free HF)
└── requirements.txt           # Local Python dependencies
```

---

## 5. 12-Week Execution Timeline

| Week | Phase | Gemini builds | You do | Model |
|---|---|---|---|---|
| 1 | Approval and setup | Folders, README, `.gitignore`, `AGENTS.md` | Get guide approval, verify HF account (>30 days, email verified), first commit | Lighter |
| 2 | Data | Cleaning and splitting notebook, `src/preprocess.py` | Download corrected CICIDS2017, check class counts | Stronger |
| 3 | ML | Random Forest, XGBoost, MLflow | Run in Colab, compare recall and F1 on validation set | Stronger |
| 4 | Explainability | SHAP, saved best model, single test-set evaluation | Check the reasons make sense | Stronger |
| 5 | API | FastAPI (using `src/preprocess.py`), SQLite, tests | Send test records | Stronger |
| 6 | Dashboard | Local Streamlit UI, `data/sample.csv` replay, severity | Run the full local demo | Lighter |
| 7 | AI report | Ollama fixed template | Verify reports against alerts | Stronger |
| 8 | Online deploy | `hf_space/` (Gradio ZeroGPU + Supabase HTTPS), `site/` (GitHub/Cloudflare Pages), `cloudflared` demo script | Set HF secrets, confirm Supabase is active, test live URL & Quick Tunnel | Stronger |
| 9 | Live capture | `pcap`-to-API script (matching CICFlowMeter version) | Set up VM, test normal and scan traffic | Stronger |
| 10–11 | Extras | 1D-CNN, Telegram, MITRE mapping | Confirm the core still works | Mixed |
| 12 | Finish | README, demo script, static site metrics update | Report, backup video, two rehearsals | Lighter |

**Workflow for every phase:** plan → approve → build → run → explain → commit.
**Minimum for review:** Weeks 1–7 deliver a complete working local project. Weeks 8–12 add
