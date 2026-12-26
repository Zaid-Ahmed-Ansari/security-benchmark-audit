"""RAG-style contextual knowledge blocks for DATASET_C."""

from __future__ import annotations

from argus.constants import RAG_MAX_TOKENS
from argus.models import Incident
from argus.truncate import enforce_token_budget, smart_truncate

_KNOWLEDGE: dict[str, dict[str, str]] = {
    "Benign Activity": {
        "technique": "T0000",
        "name": "Benign Activity",
        "definition": "Routine enterprise access with no attack pattern.",
        "indicators": "Successful auth only; no burst failures or suspicious follow-on.",
        "recommendation": "Close as false positive after user confirmation.",
    },
    "Brute Force": {
        "technique": "T1110",
        "name": "Brute Force",
        "definition": "Many password guesses against one account or service.",
        "indicators": "High failure rate from one IP; SSH/RDP lockouts; IDS brute-force hits.",
        "recommendation": "Block source IP; reset targeted account; enable MFA.",
    },
    "Password Spray": {
        "technique": "T1110.003",
        "name": "Password Spray",
        "definition": "One common password tried against many accounts.",
        "indicators": "Many users; few attempts each; same source IP and password pattern.",
        "recommendation": "Block source; reset sprayed accounts; enforce conditional access.",
    },
    "Credential Stuffing": {
        "technique": "T1110.004",
        "name": "Credential Stuffing",
        "definition": "Breached username/password pairs tested at scale.",
        "indicators": "Login API 401 bursts; diverse IPs; scripted user-agents.",
        "recommendation": "Revoke sessions; force reset; add rate limiting.",
    },
    "Reconnaissance": {
        "technique": "T1595",
        "name": "Active Scanning",
        "definition": "Probing infrastructure to map services and attack surface.",
        "indicators": "Firewall deny spikes; NMAP signatures; sequential port probes.",
        "recommendation": "Block scanner; review exposed services; patch perimeter.",
    },
    "Privilege Escalation": {
        "technique": "T1068",
        "name": "Privilege Escalation",
        "definition": "Exploit or misconfig used to gain higher privileges.",
        "indicators": "SeDebugPrivilege; admin group changes; exploit parent processes.",
        "recommendation": "Isolate host; remove admin rights; patch vulnerable software.",
    },
    "Defense Evasion": {
        "technique": "T1562",
        "name": "Impair Defenses",
        "definition": "Disabling logging, AV, or audit controls.",
        "indicators": "Event 1102 log clear; Defender tampering; encoded PowerShell.",
        "recommendation": "Isolate endpoint; restore logging and AV; hunt persistence.",
    },
    "Malware Execution": {
        "technique": "T1204",
        "name": "User Execution",
        "definition": "User opens malicious file causing code execution.",
        "indicators": "Office spawning unusual child; outbound C2; AV/IDS hits.",
        "recommendation": "Isolate host; kill process tree; block C2 destinations.",
    },
    "Data Exfiltration": {
        "technique": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "definition": "Sensitive data sent to external destination.",
        "indicators": "DLP bulk upload; rclone/curl egress; large outbound transfers.",
        "recommendation": "Block egress; preserve logs; assess data exposure.",
    },
    "Insider Threat": {
        "technique": "T1078",
        "name": "Valid Accounts",
        "definition": "Insider abuses legitimate credentials to steal data.",
        "indicators": "HR lifecycle flags; bulk downloads; off-role data access.",
        "recommendation": "Coordinate with HR/legal; suspend account; preserve evidence.",
    },
}


def build_rag_incident_summary(incident: Incident) -> str:
    """Compact incident bullets for the RAG prompt header."""
    from argus.condense import build_compact_summary

    return build_compact_summary(incident)


def build_rag_user_content(incident: Incident, incident_summary: str) -> str:
    kb = _KNOWLEDGE[incident.category]
    secondary = incident.mitre[1] if len(incident.mitre) > 1 else None

    mitre_block = (
        f"MITRE:\n{kb['technique']}\n{kb['name']}\n\n"
        f"Definition:\n{kb['definition']}\n\n"
        f"Indicators:\n{kb['indicators']}"
    )
    if secondary:
        mitre_block += f"\n\nSecondary:\n{secondary}"

    text = (
        f"=== INCIDENT ===\n\n"
        f"{incident_summary.strip()}\n\n"
        f"=== RETRIEVED CONTEXT ===\n\n"
        f"{mitre_block}\n\n"
        f"Recommendation:\n{kb['recommendation']}\n\n"
        f"=== END ==="
    )

    return enforce_token_budget(
        text,
        RAG_MAX_TOKENS,
        regenerate=lambda: _compact_rag(incident, incident_summary),
    )


def _compact_rag(incident: Incident, incident_summary: str) -> str:
    kb = _KNOWLEDGE[incident.category]
    summary_lines = incident_summary.strip().split("\n")[:8]
    text = (
        f"=== INCIDENT ===\n\n"
        + "\n".join(summary_lines)
        + f"\n\n=== RETRIEVED CONTEXT ===\n\n"
        f"MITRE: {kb['technique']} {kb['name']}\n"
        f"Indicators: {kb['indicators']}\n"
        f"Recommendation: {kb['recommendation']}\n\n"
        f"=== END ==="
    )
    return smart_truncate(text, RAG_MAX_TOKENS)
