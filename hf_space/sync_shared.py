"""Sync shared modules and model artifacts into hf_space/ for standalone deployment.

Run from the repository root before pushing hf_space/ to a Hugging Face Space repo.
The generated hf_space/src/, hf_space/api/, and hf_space/models/ directories are
gitignored on GitHub so duplicates and best_model.joblib stay out of git history.
"""

from __future__ import annotations

import shutil
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
HF_DIR = REPO_ROOT / "hf_space"

SHARED_FILES = [
    ("src/preprocess.py", "src/preprocess.py"),
    ("src/explain.py", "src/explain.py"),
    ("src/mitre.py", "src/mitre.py"),
    ("src/playbooks.py", "src/playbooks.py"),
    ("api/severity.py", "api/severity.py"),
    ("api/d1_client.py", "api/d1_client.py"),
    ("api/reporter.py", "api/reporter.py"),
    ("api/gemini_reporter.py", "api/gemini_reporter.py"),
]

MODEL_FILES = [
    "models/feature_schema.json",
    "models/model_metadata.json",
    "models/best_model.joblib",
]


def main() -> None:
    for src_rel, dst_rel in SHARED_FILES:
        src = REPO_ROOT / src_rel
        dst = HF_DIR / dst_rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        print(f"Copied {src_rel} -> hf_space/{dst_rel}")

    models_dst = HF_DIR / "models"
    models_dst.mkdir(parents=True, exist_ok=True)
    for rel in MODEL_FILES:
        src = REPO_ROOT / rel
        if src.exists():
            dst = HF_DIR / rel
            shutil.copy2(src, dst)
            print(f"Copied {rel} -> hf_space/{rel}")
        else:
            print(f"Skipped (not found yet): {rel}")

    # Ensure Python package markers exist in standalone copy
    for pkg in ("src", "api"):
        init_file = HF_DIR / pkg / "__init__.py"
        if not init_file.exists():
            init_file.write_text("", encoding="utf-8")

    print("\nDone. hf_space/ is ready to push to your Hugging Face Space repository.")


if __name__ == "__main__":
    main()
