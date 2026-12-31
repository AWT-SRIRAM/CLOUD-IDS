---
title: CLOUD-IDS
emoji: 🛡️
colorFrom: blue
colorTo: indigo
sdk: gradio
python_version: "3.11"
app_file: app.py
pinned: false
license: mit
---

# CLOUD-IDS — Online ML + SHAP Inference Engine

Always-online intrusion detection demo powered by the shared `src/preprocess.py`, `src/explain.py`, and `src/mitre.py` modules, with optional **Gemini REST API** incident reporting.

## Platform Notes
- **CPU Inference:** Tree-model and SHAP inference intentionally run **outside `@spaces.GPU`** so requests never burn the daily 5-minute ZeroGPU quota.
- **Python Version:** Explicitly pinned to `3.11` (never rely on EOL default `3.10`).
- **Stateless Storage:** No SQLite or local files are persisted on the ephemeral Space disk. Flagged attacks (and optional `report_text`) are written over HTTPS port `443` to **Cloudflare D1** using parameterized SQL.
- **Optional Live LLM Reports:** When `GEMINI_API_KEY` is set in Space Secrets, single attack flows and up to `5` `HIGH`/`CRITICAL` attacks per CSV upload receive a grounded 5-section Markdown incident report via Google's `generateContent` REST endpoint over HTTPS port `443`. If unset, the Space runs cleanly in SHAP-only mode.

## Space Secrets
Set these in **Space Settings → Variables and secrets**:
- `CF_ACCOUNT_ID` — Cloudflare account ID (required for D1 writes)
- `CF_D1_DATABASE_ID` — Cloudflare D1 database UUID (required for D1 writes)
- `CF_API_TOKEN` — Scoped D1 Write API Token (required for D1 writes)
- `GEMINI_API_KEY` — Free Google AI Studio API key (optional, enables live LLM incident reports)
- `GEMINI_MODEL` — Optional override (default: `gemini-3.5-flash-lite`)
- `GEMINI_MAX_REPORTS_PER_BATCH` — Optional per-CSV report cap (default: `5`)

## Syncing Standalone Space Files
From the repository root, run:

```powershell
python hf_space/sync_shared.py
```

This copies `src/preprocess.py`, `src/explain.py`, `src/mitre.py`, `api/severity.py`, `api/d1_client.py`, `api/reporter.py`, `api/gemini_reporter.py`, and available `models/` artifacts into `hf_space/` (all gitignored on GitHub so you can push `hf_space/` directly to Hugging Face Spaces).
