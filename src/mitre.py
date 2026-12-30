"""Static MITRE ATT&CK technique lookup for CICIDS2017 attack families (Phase 10).

Zero external calls and zero DB schema changes — enriched dynamically in API
responses, the local Streamlit dashboard, and the Ollama prompt context.
"""

from __future__ import annotations

from typing import Any

# Ordered from more specific to broader keywords (case-insensitive substring match).
_MITRE_RULES: tuple[tuple[str, dict[str, str]], ...] = (
    (
        "heartbleed",
        {
            "tactic": "Credential Access",
            "technique_id": "T1552",
            "technique_name": "Unsecured Credentials",
            "url": "https://attack.mitre.org/techniques/T1552/",
        },
    ),
    (
        "sql injection",
        {
            "tactic": "Initial Access",
            "technique_id": "T1190",
            "technique_name": "Exploit Public-Facing Application",
            "url": "https://attack.mitre.org/techniques/T1190/",
        },
    ),
    (
        "web attack",
        {
            "tactic": "Initial Access",
            "technique_id": "T1190",
            "technique_name": "Exploit Public-Facing Application",
            "url": "https://attack.mitre.org/techniques/T1190/",
        },
    ),
    (
        "xss",
        {
            "tactic": "Initial Access",
            "technique_id": "T1190",
            "technique_name": "Exploit Public-Facing Application",
            "url": "https://attack.mitre.org/techniques/T1190/",
        },
    ),
    (
        "ddos",
        {
            "tactic": "Impact",
            "technique_id": "T1498",
            "technique_name": "Network Denial of Service",
            "url": "https://attack.mitre.org/techniques/T1498/",
        },
    ),
    (
        "dos",
        {
            "tactic": "Impact",
            "technique_id": "T1498",
            "technique_name": "Network Denial of Service",
            "url": "https://attack.mitre.org/techniques/T1498/",
        },
    ),
    (
        "portscan",
        {
            "tactic": "Discovery",
            "technique_id": "T1046",
            "technique_name": "Network Service Discovery",
            "url": "https://attack.mitre.org/techniques/T1046/",
        },
    ),
    (
        "port scan",
        {
            "tactic": "Discovery",
            "technique_id": "T1046",
            "technique_name": "Network Service Discovery",
            "url": "https://attack.mitre.org/techniques/T1046/",
        },
    ),
    (
        "brute force",
        {
            "tactic": "Credential Access",
            "technique_id": "T1110",
            "technique_name": "Brute Force",
            "url": "https://attack.mitre.org/techniques/T1110/",
        },
    ),
    (
        "patator",
        {
            "tactic": "Credential Access",
            "technique_id": "T1110",
            "technique_name": "Brute Force",
            "url": "https://attack.mitre.org/techniques/T1110/",
        },
    ),
    (
        "bot",
        {
            "tactic": "Command and Control",
            "technique_id": "T1071",
            "technique_name": "Application Layer Protocol",
            "url": "https://attack.mitre.org/techniques/T1071/",
        },
    ),
    (
        "infiltration",
        {
            "tactic": "Lateral Movement",
            "technique_id": "T1021",
            "technique_name": "Remote Services",
            "url": "https://attack.mitre.org/techniques/T1021/",
        },
    ),
)


def map_label_to_mitre(predicted_label: str) -> dict[str, Any] | None:
    """Return MITRE ATT&CK metadata dict for an attack label, or None for BENIGN/unknown."""
    clean = (predicted_label or "").strip()
    if not clean or clean.upper() == "BENIGN":
        return None
    lower = clean.lower()
    for keyword, info in _MITRE_RULES:
        if keyword in lower:
            return dict(info)
    return None
