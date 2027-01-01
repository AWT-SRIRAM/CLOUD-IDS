"""Deterministic, grounded MITRE ATT&CK remediation playbooks for CLOUD-IDS.

Zero vector DB overhead and zero external calls: provides curated, verifiable
response steps keyed by MITRE technique ID so both the Alert Inspector and the
LLM report prompt reference grounded guidance instead of guessing.
"""

from __future__ import annotations

from typing import Any

PLAYBOOKS: dict[str, dict[str, Any]] = {
    "T1498": {
        "technique_id": "T1498",
        "title": "Network Denial of Service (DoS / DDoS)",
        "escalation": "L2 Immediate",
        "steps": [
            "Check edge firewall, load balancer, and reverse-proxy logs for connection spikes or stalled HTTP sessions matching the alert timestamp.",
            "Confirm whether the burst corresponds to scheduled load testing or legitimate traffic surges before blocking.",
            "Apply rate limiting, tighter idle/header timeouts, or upstream WAF/CDN DDoS mitigation if abnormal traffic persists.",
        ],
        "reference_url": "https://attack.mitre.org/techniques/T1498/",
    },
    "T1046": {
        "technique_id": "T1046",
        "title": "Network Service Discovery (PortScan)",
        "escalation": "L1 Triage",
        "steps": [
            "Review firewall deny logs around the timestamp to determine whether scanning came from an authorized vulnerability scanner.",
            "Verify that only intended public ports and services are exposed on affected subnets.",
            "Escalate to L2 if the scan is followed by brute-force, web-exploit, or lateral-movement alerts.",
        ],
        "reference_url": "https://attack.mitre.org/techniques/T1046/",
    },
    "T1190": {
        "technique_id": "T1190",
        "title": "Exploit Public-Facing Application (Web Attack)",
        "escalation": "L2 Immediate",
        "steps": [
            "Inspect WAF, reverse-proxy, and application logs near the alert timestamp for SQLi, XSS, or repeated malformed parameters.",
            "Confirm whether any suspicious requests returned HTTP 200/500 responses indicating possible execution or data exposure.",
            "Tighten WAF rules, validate parameterized queries/output encoding, and rotate exposed session secrets if impact is suspected.",
        ],
        "reference_url": "https://attack.mitre.org/techniques/T1190/",
    },
    "T1110": {
        "technique_id": "T1110",
        "title": "Brute Force (FTP / SSH / Auth)",
        "escalation": "L2 Review",
        "steps": [
            "Correlate authentication logs (SSH, FTP, web login) around the timestamp for repeated failures or unexpected successful logins.",
            "Enforce MFA, key-only SSH, and account lockout / fail2ban throttling on exposed authentication endpoints.",
            "Reset credentials immediately if any anomalous successful login follows the failed burst.",
        ],
        "reference_url": "https://attack.mitre.org/techniques/T1110/",
    },
    "T1071": {
        "technique_id": "T1071",
        "title": "Application Layer Protocol (Bot / C2)",
        "escalation": "L2 Immediate",
        "steps": [
            "Inspect outbound DNS, proxy, and firewall logs around the timestamp for periodic beaconing or unfamiliar external domains.",
            "Identify the originating host and check running processes/scheduled tasks for unauthorized software.",
            "Quarantine the host if repeated C2 beacons are confirmed in endpoint or SIEM telemetry.",
        ],
        "reference_url": "https://attack.mitre.org/techniques/T1071/",
    },
    "T1021": {
        "technique_id": "T1021",
        "title": "Remote Services (Infiltration / Lateral Movement)",
        "escalation": "L2 Immediate",
        "steps": [
            "Audit remote-service authentication logs (RDP, SSH, SMB, WinRM) around the timestamp for unusual internal hops.",
            "Verify whether the source account is authorized to access the targeted host or segment.",
            "Restrict east-west network segmentation and revoke compromised credentials pending L2 investigation.",
        ],
        "reference_url": "https://attack.mitre.org/techniques/T1021/",
    },
    "T1552": {
        "technique_id": "T1552",
        "title": "Unsecured Credentials / Memory Exposure (Heartbleed)",
        "escalation": "L2 Immediate",
        "steps": [
            "Verify TLS/OpenSSL library versions on exposed services against patched baselines.",
            "Inspect TLS handshake anomalies and outbound traffic spikes around the alert timestamp.",
            "Patch vulnerable services, rotate TLS private keys/certificates, and invalidate active sessions/tokens if exposure is confirmed.",
        ],
        "reference_url": "https://attack.mitre.org/techniques/T1552/",
    },
}


def get_playbook(mitre: dict[str, Any] | str | None) -> dict[str, Any] | None:
    """Return a copy of the curated playbook for a MITRE dict or technique ID."""
    if isinstance(mitre, dict):
        tech_id = str(mitre.get("technique_id") or "").strip().upper()
    elif isinstance(mitre, str):
        tech_id = mitre.strip().upper()
    else:
        return None
    entry = PLAYBOOKS.get(tech_id)
    if entry is None:
        return None
    return {
        **entry,
        "steps": list(entry["steps"]),
    }
