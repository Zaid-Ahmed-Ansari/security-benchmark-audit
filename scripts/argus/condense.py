"""Intelligent log condensation for DATASET_B."""

from __future__ import annotations

import re
from collections import Counter

from argus.constants import CONDENSED_MAX_TOKENS
from argus.models import Incident, LogEvent
from argus.truncate import enforce_token_budget, smart_truncate


def build_compact_summary(incident: Incident) -> str:
    """Short incident bullets for RAG === INCIDENT === section."""
    evidence = [e for e in incident.sorted_events() if e.is_evidence]
    parts = [
        incident.category,
        f"Source IP: {incident.identity.attacker_ip}",
        _attack_timeline(incident, evidence).replace("Attack timeline:\n\n", ""),
        _indicators_block(incident, evidence).replace("Indicators:\n\n", ""),
    ]
    return "\n".join(p for p in parts if p).strip()


def condense_incident(incident: Incident) -> str:
    events = incident.sorted_events()
    evidence = [e for e in events if e.is_evidence]
    noise = [e for e in events if e.is_noise]

    sections = [
        f"=== INCIDENT {incident.scenario_id} | Analyst Condensed View ===",
        _attack_timeline(incident, evidence),
        _indicators_block(incident, evidence),
        _suspicious_assets(incident, evidence),
    ]
    if noise:
        sections.append(_noise_block(noise))

    text = "\n\n".join(s for s in sections if s).strip()
    return enforce_token_budget(text, CONDENSED_MAX_TOKENS, regenerate=lambda: _regenerate(incident))


def _regenerate(incident: Incident) -> str:
    events = incident.sorted_events()
    evidence = [e for e in events if e.is_evidence][:15]
    text = "\n\n".join([
        f"=== INCIDENT {incident.scenario_id} | Analyst Condensed View ===",
        _attack_timeline(incident, evidence),
        _indicators_block(incident, evidence),
        _suspicious_assets(incident, evidence),
    ]).strip()
    return smart_truncate(text, CONDENSED_MAX_TOKENS)


def _attack_timeline(incident: Incident, evidence: list[LogEvent]) -> str:
    handler = _TIMELINE_HANDLERS.get(incident.category, _generic_timeline)
    return "Attack timeline:\n\n" + handler(incident, evidence)


def _indicators_block(incident: Incident, evidence: list[LogEvent]) -> str:
    handler = _INDICATOR_HANDLERS.get(incident.category, _generic_indicators)
    return "Indicators:\n\n" + handler(incident, evidence)


def _suspicious_assets(incident: Incident, evidence: list[LogEvent]) -> str:
    assets = {incident.identity.primary_host, incident.identity.attacker_ip}
    if any("VPN" in e.content or e.source == "vpn" for e in evidence):
        assets.add("VPN Gateway")
    if any("azure" in e.source for e in evidence):
        assets.add("Azure AD")
    if any(e.source == "firewall" for e in evidence):
        assets.add("Perimeter Firewall")
    lines = ["Suspicious Assets:"] + [f"- {a}" for a in sorted(assets)]
    return "\n".join(lines)


def _noise_block(noise: list[LogEvent]) -> str:
    kinds = Counter(e.source for e in noise)
    top = kinds.most_common(1)[0][0] if kinds else "unknown"
    return f"Noise:\n\n{len(noise)} unrelated {top} requests"


def _window_minutes(events: list[LogEvent]) -> int:
    if not events:
        return 0
    stamps = [e.timestamp for e in events]
    return max(1, int((max(stamps) - min(stamps)).total_seconds() / 60))


def _count_failures(evidence: list[LogEvent]) -> int:
    return sum(
        1 for e in evidence
        if any(x in e.content for x in ("Failed password", "UserLoginFailed", "result=FAIL", " 401 "))
    )


def _distinct_users(evidence: list[LogEvent], incident: Incident) -> int:
    users: set[str] = set()
    for e in evidence:
        for pat in (r"for (\S+) from", r"user=(\S+) ", r"userPrincipalName\":\"([^\"]+)"):
            m = re.search(pat, e.content)
            if m:
                users.add(m.group(1).split("@")[0])
    return len(users) or len(incident.identity.secondary_users) + 1


def _spray_timeline(incident: Incident, evidence: list[LogEvent]) -> str:
    users = _distinct_users(evidence, incident)
    fails = _count_failures(evidence)
    return "\n".join([
        "00:00",
        f"External IP {incident.identity.attacker_ip}",
        "attempted login",
        f"{users} unique users",
        f"~{_window_minutes(evidence)} min window",
        f"{fails} authentication failures",
    ])


def _spray_indicators(incident: Incident, evidence: list[LogEvent]) -> str:
    users = _distinct_users(evidence, incident)
    fails = _count_failures(evidence)
    return "\n".join([
        f"Failed logins: {fails}",
        f"Distinct users: {users}",
        "Alert: Azure AD Password Spray",
        f"Source IP: {incident.identity.attacker_ip}",
        "MITRE: T1110.003",
    ])


def _brute_timeline(incident: Incident, evidence: list[LogEvent]) -> str:
    fails = _count_failures(evidence)
    return "\n".join([
        "00:00",
        f"External IP {incident.identity.attacker_ip}",
        f"SSH brute force against {incident.identity.primary_host}",
        f"{fails} failed attempts",
        f"~{_window_minutes(evidence)} min window",
    ])


def _brute_indicators(incident: Incident, evidence: list[LogEvent]) -> str:
    return "\n".join([
        f"Failed logins: {_count_failures(evidence)}",
        f"Target host: {incident.identity.primary_host}",
        "Alert: Suricata ET SCAN SSH BruteForce",
        f"Source IP: {incident.identity.attacker_ip}",
        "MITRE: T1110",
    ])


def _benign_timeline(incident: Incident, evidence: list[LogEvent]) -> str:
    return "\n".join([
        "09:00",
        f"User {incident.identity.primary_user}",
        f"Corporate IP {incident.identity.internal_ip}",
        "Routine VPN and M365 logons",
        "No burst authentication failures",
    ])


def _benign_indicators(incident: Incident, evidence: list[LogEvent]) -> str:
    return "\n".join([
        "Failed logins: 0 (attack-related)",
        f"Successful sessions: {len(evidence)}",
        f"Primary host: {incident.identity.primary_host}",
        "Alert: none",
    ])


def _generic_timeline(incident: Incident, evidence: list[LogEvent]) -> str:
    return "\n".join([
        "00:00",
        f"Category: {incident.category}",
        f"Actor IP: {incident.identity.attacker_ip}",
        f"Evidence events: {len(evidence)}",
        f"Window: ~{_window_minutes(evidence)} min",
    ])


def _generic_indicators(incident: Incident, evidence: list[LogEvent]) -> str:
    mitre = incident.mitre[0] if incident.mitre else "T0000"
    return "\n".join([
        f"Category: {incident.category}",
        f"Evidence count: {len(evidence)}",
        f"MITRE: {mitre}",
        f"Primary user: {incident.identity.primary_user}",
    ])


def _stuffing_timeline(incident: Incident, evidence: list[LogEvent]) -> str:
    ips = len({m.group(1) for e in evidence for m in [re.search(r"client=([\d.]+)", e.content)] if m})
    return "\n".join([
        "00:00",
        "Credential stuffing against login API",
        f"{ips} distinct source IPs",
        f"{_count_failures(evidence)} failed API logins",
    ])


def _stuffing_indicators(incident: Incident, evidence: list[LogEvent]) -> str:
    return "\n".join([
        f"Failed logins: {_count_failures(evidence)}",
        "User-Agent: python-requests",
        "Alert: M365 unfamiliar-features login",
        "MITRE: T1110.004",
    ])


def _recon_timeline(incident: Incident, evidence: list[LogEvent]) -> str:
    denies = sum(1 for e in evidence if "action=deny" in e.content)
    return "\n".join([
        "00:00",
        f"Scanner IP {incident.identity.attacker_ip}",
        f"{denies} denied connection attempts",
        "Multi-port probe pattern",
    ])


def _recon_indicators(incident: Incident, evidence: list[LogEvent]) -> str:
    return "\n".join([
        f"Firewall denies: {sum(1 for e in evidence if 'action=deny' in e.content)}",
        "Alert: Suricata NMAP scan signature",
        f"Target: {incident.identity.internal_ip}",
        "MITRE: T1595",
    ])


def _privesc_timeline(incident: Incident, evidence: list[LogEvent]) -> str:
    return "\n".join([
        "00:00",
        f"User {incident.identity.primary_user}",
        f"Host {incident.identity.primary_host}",
        "SeDebugPrivilege assigned",
        "Added to local Administrators",
    ])


def _privesc_indicators(incident: Incident, evidence: list[LogEvent]) -> str:
    return "\n".join([
        "Event 4672: special privileges",
        "Event 4732: admin group change",
        "Parent: exploit binary in Downloads",
        "MITRE: T1068",
    ])


def _evasion_timeline(incident: Incident, evidence: list[LogEvent]) -> str:
    return "\n".join([
        "00:00",
        f"User {incident.identity.primary_user}",
        "Encoded PowerShell execution",
        "Security log cleared (1102)",
        "Defender tampering detected",
    ])


def _evasion_indicators(incident: Incident, evidence: list[LogEvent]) -> str:
    return "\n".join([
        "Event 1102: audit log cleared",
        "Sysmon 13: DisableAntiSpyware set",
        "rsyslog service stopped",
        "MITRE: T1562",
    ])


def _malware_timeline(incident: Incident, evidence: list[LogEvent]) -> str:
    return "\n".join([
        "00:00",
        f"Host {incident.identity.primary_host}",
        "WINWORD.EXE spawned payload",
        f"Outbound beacon to {incident.identity.attacker_ip}:443",
    ])


def _malware_indicators(incident: Incident, evidence: list[LogEvent]) -> str:
    return "\n".join([
        "Parent: Microsoft Office",
        "Sysmon process create + network connect",
        "Alert: IDS Trojan.GenericKD",
        "MITRE: T1204",
    ])


def _exfil_timeline(incident: Incident, evidence: list[LogEvent]) -> str:
    return "\n".join([
        "00:00",
        f"User {incident.identity.primary_user}",
        "Archive created in Documents",
        "rclone upload to external domain",
    ])


def _exfil_indicators(incident: Incident, evidence: list[LogEvent]) -> str:
    chunks = sum(1 for e in evidence if "chunk_upload" in e.content or "bytes_sent=" in e.content)
    return "\n".join([
        "Tool: rclone",
        f"Transfer segments: {max(chunks, 1)}",
        "Alert: DLP PII_Bulk_Upload critical",
        "MITRE: T1041",
    ])


def _insider_timeline(incident: Incident, evidence: list[LogEvent]) -> str:
    return "\n".join([
        "00:00",
        f"User {incident.identity.primary_user}",
        "HR notice-period activity",
        "Bulk S3 GetObject and file share access",
    ])


def _insider_indicators(incident: Incident, evidence: list[LogEvent]) -> str:
    s3 = sum(1 for e in evidence if "GetObject" in e.content)
    return "\n".join([
        f"S3 GetObject calls: {s3}",
        "Sensitive finance share accessed",
        "CASB bulk download alert",
        "MITRE: T1078",
    ])


_TIMELINE_HANDLERS = {
    "Benign Activity": _benign_timeline,
    "Brute Force": _brute_timeline,
    "Password Spray": _spray_timeline,
    "Credential Stuffing": _stuffing_timeline,
    "Reconnaissance": _recon_timeline,
    "Privilege Escalation": _privesc_timeline,
    "Defense Evasion": _evasion_timeline,
    "Malware Execution": _malware_timeline,
    "Data Exfiltration": _exfil_timeline,
    "Insider Threat": _insider_timeline,
}

_INDICATOR_HANDLERS = {
    "Benign Activity": _benign_indicators,
    "Brute Force": _brute_indicators,
    "Password Spray": _spray_indicators,
    "Credential Stuffing": _stuffing_indicators,
    "Reconnaissance": _recon_indicators,
    "Privilege Escalation": _privesc_indicators,
    "Defense Evasion": _evasion_indicators,
    "Malware Execution": _malware_indicators,
    "Data Exfiltration": _exfil_indicators,
    "Insider Threat": _insider_indicators,
}
