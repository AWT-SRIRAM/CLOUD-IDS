# AGENTS.md — Project Rules & Workflow

This repository implements the blueprint in `docs/blueprint.md`. All agents working in this repo must follow these rules.

## 1. Phase Workflow
Every phase follows: **plan → approve → build → run → explain → commit & push**.
- Do not build ahead of the approved phase.
- Ask before installing heavy dependencies or changing model scope.
- Once a phase/update is approved and completed, commit and push changes to `origin main` (`https://github.com/AWT-SRIRAM/CLOUD-IDS`).
- **Minimum for review:** Phases 1–7 (complete local core). Phases 8–11 add zero-card online deployment (Hugging Face Spaces + Cloudflare D1 + Cloudflare Pages + GitHub Pages), live packet capture, optional extensions, and final packaging.

## 2. Core Engineering Rules (Phases 2–7)
- **RAM Budget (16 GB Windows 11):** Load the corrected CICIDS2017 dataset in chunks; never assume the full raw CSVs fit comfortably in memory alongside notebooks/tools.
- **Data Splitting & Evaluation Hygiene:**
  - Split into **train / validation / test** sets.
  - Tune and select the winning model strictly on the **validation set** (recall and F1).
  - Evaluate the **test set once** at the end for final reported metrics.
- **Shared Preprocessing (`src/preprocess.py`):**
  - Keep all cleaning, identifier/zero-variance column drops, type casting, and feature ordering inside `src/preprocess.py`.
  - Training notebooks, local FastAPI (`api/`), and the Hugging Face Gradio app (`hf_space/`) must all import `src/preprocess.py` so training and serving features never drift.
- **Model Scope:**
  - Core models: **Random Forest** and **XGBoost** (trained in Google Colab, tracked with MLflow).
  - **LightGBM is optional** — omit it unless explicitly approved by the user/guide.
- **Explainability (SHAP):**
  - Save SHAP artifacts alongside the winning tree model so flagged alerts carry human-readable feature attributions.
- **Shared SQLite Schema (`db/schema.sql`):**
  - Define the `alerts` table once in `db/schema.sql` with indexes on `created_at` and `severity` for both local SQLite (Phase 5) and Cloudflare D1 (Phase 8).
- **Data & Model Tracking:**
  - Keep `data/raw/` and `data/processed/` gitignored.
  - Keep `data/sample.csv` tracked in Git for dashboard CSV replay.
  - Keep `models/*` gitignored by default (Phase 8 may upload the model directly to HF Space or add an explicit `!models/best_model.joblib` exception).
- **Local AI Incident Reporting:**
  - Use **local Ollama** with a fixed prompt template to summarize structured alerts. Always keep outputs verifiable against raw alert fields.

## 3. Online Deployment Rules (Phase 8 — Zero Billing Card)
- **Hugging Face Spaces (`hf_space/`):**
  - Free personal accounts (>30 days, verified email) use **Gradio ZeroGPU** (Docker/Streamlit Spaces require PRO).
  - Keep tree-model and SHAP inference **outside `@spaces.GPU`** so CPU inference does not burn the 5-minute/day GPU quota.
  - Run in **SHAP-only mode** (no Ollama).
  - Explicitly set `python_version` in `hf_space/README.md` (never rely on default `3.10`, which is EOL).
  - Write flagged alerts to **Cloudflare D1** over HTTPS port 443 via the D1 REST API (`POST /accounts/{account_id}/d1/database/{database_id}/query`) using a scoped D1 Write API Token stored in **HF Space Secrets**.
  - Never persist SQLite/files on Spaces (ephemeral disk wipes on restarts/sleep).
- **Cloudflare D1 (Free Tier):**
  - Reuse `db/schema.sql` with indexes on `created_at` and `severity` to stay within the hard daily caps (5M row reads/day, 100k row writes/day, 500 MB max per DB).
  - Store API tokens strictly in **HF Space Secrets** (or local `.env`, gitignored).
- **Cloudflare Pages + Pages Functions (`frontend/`):**
  - Bind Cloudflare D1 natively to `frontend/functions/api/alerts.js` so the browser calls `/api/alerts` without any Cloudflare credentials in client-side code.
  - Keep `wrangler.toml` free of secrets (IDs only).
- **GitHub Pages (`site/`):**
  - Static HTML/CSS/JS showcase only (public repo, deployed via GitHub Actions).
  - **Never** include backend logic, API keys, or database credentials in `site/`.
- **Cloudflare Quick Tunnel (`cloudflared`):**
  - Use only for temporary live HTTPS demos of the local FastAPI/Streamlit + Ollama stack (`cloudflared tunnel --url http://localhost:8501`).
  - Account for random `trycloudflare.com` URL per run, 200 in-flight request limit, no SSE, and no uptime guarantee.

## 4. Live Packet Capture Rules (Phase 9)
- Use the **exact same CICFlowMeter version** that generated the corrected CICIDS2017 dataset for extracting flows from VM normal/scan traffic.
- Always keep `data/sample.csv` replay working as the guaranteed demo fallback.
