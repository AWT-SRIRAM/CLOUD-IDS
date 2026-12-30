"""Shared severity mapping helper for CLOUD-IDS.

Used by:
- api/main.py (Phase 5 local FastAPI)
- dashboard/app.py (Phase 6 local Streamlit dashboard)
- hf_space/app.py (Phase 8 Hugging Face Gradio Space)
"""

from __future__ import annotations

# Base severity tier per normalized attack label / keyword (case-insensitive substring match).
_LABEL_BASE_SEVERITY: tuple[tuple[str, str], ...] = (
    ("heartbleed", "CRITICAL"),
    ("infiltration", "CRITICAL"),
    ("sql injection", "CRITICAL"),
    ("ddos", "CRITICAL"),
    ("bot", "HIGH"),
    ("dos", "HIGH"),
    ("web attack", "HIGH"),
    ("xss", "HIGH"),
    ("brute force", "HIGH"),
    ("patator", "HIGH"),
    ("portscan", "MEDIUM"),
    ("port scan", "MEDIUM"),
)

_TIER_ORDER = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def classify_severity(predicted_label: str, confidence: float) -> str:
    """Map (predicted_label, confidence) to one of INFO / LOW / MEDIUM / HIGH / CRITICAL.

    - BENIGN always returns INFO.
    - Attack labels start at a family base tier and step down one tier when
      confidence is moderate/low (< 0.60), keeping alerts calibrated.
    """
    label_clean = (predicted_label or "").strip()
    if label_clean.upper() == "BENIGN":
        return "INFO"

    lower = label_clean.lower()
    base = "MEDIUM"
    for keyword, tier in _LABEL_BASE_SEVERITY:
        if keyword in lower:
            base = tier
            break

    idx = _TIER_ORDER.index(base)
    conf = float(confidence)
    if conf < 0.45:
        idx = max(1, idx - 2)  # Attack stays at least LOW
    elif conf < 0.65:
        idx = max(1, idx - 1)
    return _TIER_ORDER[idx]
