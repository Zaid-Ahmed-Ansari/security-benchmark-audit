"""v3 user-text renderers without category, MITRE, or scenario identifiers."""

from __future__ import annotations

import re
from collections import Counter

from argus.constants import (
    CONDENSED_MAX_TOKENS,
    RAW_HARD_MAX_LINES,
    RAW_MAX_LINES,
    RAW_MAX_TOKENS,
    RAW_MIN_LINES,
)
from argus.models import Incident, LogEvent
from argus.truncate import cap_log_lines, enforce_token_budget, smart_truncate, summarize_repeated_lines


_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_USER_RE = re.compile(
    r"(?:for|user=|TargetUserName\">|userPrincipalName\":\"|SubjectUserName\">|"
    r"body_user=\")([A-Za-z0-9._-]+)",
)
_PORT_RE = re.compile(r"(?:dst_port=|DestinationPort\">|: )(\d{2,5})\b")


def build_raw_user_content_v3(incident: Incident) -> str:
    events = incident.sorted_events()
    header = (
        "=== SOC TELEMETRY BUNDLE ===\n"
        f"Primary user: {incident.identity.primary_user} | "
        f"Host: {incident.identity.primary_host} | "
        f"Internal IP: {incident.identity.internal_ip} | "
        f"External actor: {incident.identity.attacker_ip}\n"
    )
    summaries = _source_summaries(events)
    summary_block = "[Event Summary]\n" + "\n".join(f"- {s}" for s in summaries)
    telemetry_lines = [e.content for e in events]
    collapsed = summarize_repeated_lines(telemetry_lines)
    sample_block = "[Telemetry Samples]\n" + "\n".join(collapsed)

    lines = (header + summary_block + "\n\n" + sample_block).split("\n")
    lines = cap_log_lines(lines, RAW_MAX_LINES)

    while len(lines) < RAW_MIN_LINES and events:
        for e in events[: RAW_MIN_LINES - len(lines)]:
            lines.append(e.content)
        lines = cap_log_lines(lines, RAW_MAX_LINES)
        break

    if len(lines) > RAW_HARD_MAX_LINES:
        lines = lines[:RAW_HARD_MAX_LINES]

    text = "\n".join(lines)
    return enforce_token_budget(
        text,
        RAW_MAX_TOKENS,
        regenerate=lambda: _compact_raw(incident),
    )


def _compact_raw(incident: Incident) -> str:
    events = incident.sorted_events()
    evidence = [e for e in events if e.is_evidence][:25]
    noise = [e for e in events if e.is_noise][:8]
    subset = evidence + noise
    header = "=== SOC TELEMETRY BUNDLE ===\n"
    summary = "[Event Summary]\n" + "\n".join(f"- {s}" for s in _source_summaries(subset))
    samples = "[Telemetry Samples]\n" + "\n".join(e.content for e in subset[:35])
    lines = cap_log_lines((header + summary + "\n\n" + samples).split("\n"), RAW_MAX_LINES)
    return "\n".join(lines)


def _source_summaries(events: list[LogEvent]) -> list[str]:
    counts: Counter[str] = Counter(e.source for e in events)
    lines: list[str] = []
    n_fail = sum(
        1
        for e in events
        if any(
            x in e.content
            for x in ("Failed password", "UserLoginFailed", "result=FAIL", " 401 ")
        )
    )
    if n_fail:
        lines.append(f"Authentication failures x{n_fail}")
    if any("4625" in e.content for e in events):
        n = sum(1 for e in events if "4625" in e.content)
        lines.append(f"Windows Event ID 4625 x{n}")
    if any("action=deny" in e.content for e in events):
        n = sum(1 for e in events if "action=deny" in e.content)
        lines.append(f"Firewall deny x{n}")
    if any("suricata" in e.content.lower() or "IDS alert" in e.content for e in events):
        lines.append("IDS alert x1")
    if any(e.is_noise for e in events):
        lines.append(f"Background noise events x{sum(1 for e in events if e.is_noise)}")
    for src, n in sorted(counts.items()):
        lines.append(f"{src} events x{n}")
    return lines[:12] or ["Mixed enterprise telemetry"]


def build_condensed_user_content_v3(incident: Incident) -> str:
    """Single class-agnostic summary for every incident."""
    events = incident.sorted_events()
    evidence = [e for e in events if e.is_evidence]
    noise = [e for e in events if e.is_noise]

    source_counts = Counter(e.source for e in events)
    fail_count = sum(
        1
        for e in evidence
        if any(
            x in e.content
            for x in ("Failed password", "UserLoginFailed", "result=FAIL", " 401 ")
        )
    )
    users = _extract_users(evidence, incident)
    ips = sorted({m.group(0) for e in evidence for m in _IP_RE.finditer(e.content)})
    ports = sorted(
        {m.group(1) for e in evidence for m in _PORT_RE.finditer(e.content)}
    )
    window = _window_minutes(evidence)
    process_tokens = _process_tokens(evidence)
    file_tokens = _file_tokens(evidence)

    sections = [
        "=== INCIDENT SUMMARY ===",
        f"Window minutes: {window}",
        f"Primary host: {incident.identity.primary_host}",
        f"Primary user: {incident.identity.primary_user}",
        f"Internal IP: {incident.identity.internal_ip}",
        f"External IPs observed: {', '.join(ips[:8]) if ips else 'none'}",
        f"Failed auth events: {fail_count}",
        f"Distinct usernames: {len(users)}",
        f"Destination ports: {', '.join(ports[:12]) if ports else 'none'}",
        "Source counts: " + ", ".join(f"{k}={v}" for k, v in sorted(source_counts.items())),
        f"Evidence events: {len(evidence)}",
        f"Noise events: {len(noise)}",
    ]
    if process_tokens:
        sections.append("Process tokens: " + ", ".join(process_tokens[:8]))
    if file_tokens:
        sections.append("File tokens: " + ", ".join(file_tokens[:6]))
    if noise:
        top = Counter(e.source for e in noise).most_common(1)[0][0]
        sections.append(f"Noise note: {len(noise)} unrelated {top} events")

    text = "\n".join(sections)
    return enforce_token_budget(
        text,
        CONDENSED_MAX_TOKENS,
        regenerate=lambda: smart_truncate(text, CONDENSED_MAX_TOKENS),
    )


def _window_minutes(events: list[LogEvent]) -> int:
    if not events:
        return 0
    stamps = [e.timestamp for e in events]
    return max(1, int((max(stamps) - min(stamps)).total_seconds() / 60))


def _extract_users(evidence: list[LogEvent], incident: Incident) -> set[str]:
    users: set[str] = set()
    for e in evidence:
        for m in _USER_RE.finditer(e.content):
            users.add(m.group(1).split("@")[0])
    if not users:
        users.add(incident.identity.primary_user)
        users.update(incident.identity.secondary_users)
    return users


def _process_tokens(evidence: list[LogEvent]) -> list[str]:
    tokens: list[str] = []
    patterns = (
        r"Image\">([^<]+\.exe)",
        r"ParentImage\">([^<]+\.exe)",
        r"\b([A-Za-z0-9_]+\.exe)\b",
        r"\b(powershell\.exe|cmd\.exe|sync_client\.exe)\b",
    )
    seen: set[str] = set()
    for e in evidence:
        for pat in patterns:
            for m in re.finditer(pat, e.content, re.I):
                name = m.group(1).split("\\")[-1]
                key = name.lower()
                if key not in seen:
                    seen.add(key)
                    tokens.append(name)
    return tokens


def _file_tokens(evidence: list[LogEvent]) -> list[str]:
    tokens: list[str] = []
    seen: set[str] = set()
    for e in evidence:
        for m in re.finditer(
            r"(?:TargetFilename\">|file=|ObjectName\">)([^<\s\"]+)",
            e.content,
        ):
            name = m.group(1).split("\\")[-1].split("/")[-1]
            if name and name.lower() not in seen:
                seen.add(name.lower())
                tokens.append(name)
    return tokens
