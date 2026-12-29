# AGENTS.md — Project Rules & Workflow

This repository implements the blueprint in `docs/blueprint.md`. All agents working in this repo must follow these rules.

## 1. Phase Workflow
Every phase follows: **plan → approve → build → run → explain → commit**.
- Do not build ahead of the approved phase.
- Ask before installing heavy dependencies, changing model scope, or committing files.
- **Minimum for review:** Weeks 1–7 (complete local core). Weeks 8–12 add no-billing-card online deployment, live packet capture, and optional extensions.

## 2. Core Engineering Rules (Weeks 2–7)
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
- **Data & Model Tracking:**
  - Keep `data/raw/` and `data/processed/` gitignored.
  - Keep `data/sample.csv` tracked in Git for dashboard CSV replay.
  - Keep `models/*` gitignored by default (Week 8 may upload the model directly to HF Space or add an explicit `!models/best_model.joblib` exception).
- **Local AI Incident Reporting:**
  - Use **local Ollama** with a fixed prompt template to summarize structured alerts. Always keep outputs verifiable against raw alert fields.

## 3. Online Deployment Rules (Week 8 — No Billing Card)
- **Hugging Face Spaces (`hf_space/`):**
  - Free personal accounts use **Gradio ZeroGPU** (Docker/Streamlit Spaces require PRO).
  - Keep tree-model and SHAP inference **outside `@spaces.GPU`** so CPU inference does not burn the 5-minute/day GPU quota.
  - Run in **SHAP-only mode** (no Ollama).
  - Explicitly set `python_version` in `hf_space/README.md` (never rely on default `3.10`, which is EOL).
  - Never persist SQLite/files on Spaces (ephemeral disk wipes on restarts/sleep).
- **Supabase (Free Tier):**
  - Outbound ports on HF Spaces are restricted to 80, 443, and 8080; always connect via the **HTTPS REST API (`supabase-py` / PostgREST on port 443)**, never direct Postgres port `5432`.
  - Store keys strictly in **Hugging Face Space Secrets** (or local `.env`, gitignored).
  - Remember free Supabase projects pause after 7 days of inactivity — resume before reviews.
- **Static Showcase Site (`site/`):**
  - Static HTML/CSS/JS only (GitHub Pages or Cloudflare Pages).
  - **Never** include backend logic, API keys, or database credentials in `site/`.
- **Cloudflare Quick Tunnel (`cloudflared`):**
  - Use only for temporary live HTTPS demos of the local FastAPI/Streamlit + Ollama stack.
  - Account for random `trycloudflare.com` URL per run, 200 in-flight request limit, no SSE, and no uptime guarantee.
  - `--allowed-mail` requires `cloudflared` 2026.9.2+ and works only for browser sessions, not API clients.

## 4. Live Packet Capture Rules (Week 9)
- Use the **exact same CICFlowMeter version** that generated the corrected CICIDS2017 dataset for extracting flows from VM normal/scan traffic.
- Always keep `data/sample.csv` replay working as the guaranteed demo fallback.
