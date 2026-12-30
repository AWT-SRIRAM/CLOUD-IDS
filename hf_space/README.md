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

Always-online **SHAP-only** intrusion detection demo (no Ollama) powered by the shared `src/preprocess.py` and `src/explain.py` modules.

## Platform Notes
- **CPU Inference:** Tree-model and SHAP inference intentionally run **outside `@spaces.GPU`** so requests never burn the daily 5-minute ZeroGPU quota.
- **Python Version:** Explicitly pinned to `3.11` (never rely on EOL default `3.10`).
- **Stateless Storage:** No SQLite or local files are persisted on the ephemeral Space disk. Flagged attacks are written over HTTPS port `443` to **Cloudflare D1** using parameterized SQL.

## Required Space Secrets
Set these in **Space Settings → Variables and secrets**:
- `CF_ACCOUNT_ID` — Cloudflare account ID
- `CF_D1_DATABASE_ID` — Cloudflare D1 database UUID
- `CF_API_TOKEN` — Scoped D1 Write API Token

## Syncing Standalone Space Files
From the repository root, run:

```powershell
python hf_space/sync_shared.py
```

This copies `src/preprocess.py`, `src/explain.py`, `api/severity.py`, `api/d1_client.py`, and available `models/` artifacts into `hf_space/` (all gitignored on GitHub so you can push `hf_space/` directly to Hugging Face Spaces).
