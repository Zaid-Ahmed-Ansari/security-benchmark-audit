"""Format raw SOC log bundles within token/line budgets."""

from __future__ import annotations

from collections import Counter

from argus.constants import (
    RAW_HARD_MAX_LINES,
    RAW_MAX_LINES,
    RAW_MAX_TOKENS,
    RAW_MIN_LINES,
)
from argus.models import Incident, LogEvent
from argus.truncate import cap_log_lines, enforce_token_budget, summarize_repeated_lines


def build_raw_user_content(incident: Incident) -> str:
    events = incident.sorted_events()
    header = (
        f"=== SOC INCIDENT {incident.scenario_id} | {incident.category} ===\n"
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

    # Pad with benign context lines if under minimum (realistic mixed sources)
    while len(lines) < RAW_MIN_LINES and len(events) > 0:
        for e in events[: RAW_MIN_LINES - len(lines)]:
            lines.append(e.content)
        lines = cap_log_lines(lines, RAW_MAX_LINES)
        if len(lines) >= RAW_MIN_LINES:
            break
        break

    if len(lines) > RAW_HARD_MAX_LINES:
        lines = lines[:RAW_HARD_MAX_LINES]

    text = "\n".join(lines)

    return enforce_token_budget(
        text,
        RAW_MAX_TOKENS,
        regenerate=lambda: _compact_regenerate(incident),
    )


def _compact_regenerate(incident: Incident) -> str:
    """Tighter regeneration: fewer sample lines."""
    events = incident.sorted_events()
    evidence = [e for e in events if e.is_evidence][:25]
    noise = [e for e in events if e.is_noise][:8]
    subset = evidence + noise
    header = f"=== SOC INCIDENT {incident.scenario_id} | {incident.category} ===\n"
    summary = "[Event Summary]\n" + "\n".join(f"- {s}" for s in _source_summaries(subset))
    samples = "[Telemetry Samples]\n" + "\n".join(e.content for e in subset[:35])
    lines = cap_log_lines((header + summary + "\n\n" + samples).split("\n"), RAW_MAX_LINES)
    return "\n".join(lines)


def _source_summaries(events: list[LogEvent]) -> list[str]:
    counts: Counter[str] = Counter()
    for e in events:
        counts[e.source] += 1

    lines: list[str] = []
    if any("Failed password" in e.content for e in events):
        n = sum(1 for e in events if "Failed password" in e.content)
        lines.append(f"SSH failed login x{n}" if n else "SSH auth activity")
    if any("4625" in e.content for e in events):
        n = sum(1 for e in events if "4625" in e.content)
        lines.append(f"Windows Event ID 4625 x{n}")
    if any("action=deny" in e.content for e in events):
        n = sum(1 for e in events if "action=deny" in e.content)
        lines.append(f"Firewall deny x{n}")
    if any("UserLoginFailed" in e.content or "result=FAIL" in e.content for e in events):
        n = sum(1 for e in events if "UserLoginFailed" in e.content or "result=FAIL" in e.content)
        lines.append(f"VPN/Azure failed auth x{n}")
    if any("ConsoleLogin" in e.content or "GetObject" in e.content for e in events):
        n = sum(1 for e in events if "ConsoleLogin" in e.content or "GetObject" in e.content)
        lines.append(f"CloudTrail events x{n}")
    if any("suricata" in e.content.lower() for e in events):
        lines.append("Suricata IDS alert x1")
    if any(e.is_noise for e in events):
        lines.append(f"Background noise events x{sum(1 for e in events if e.is_noise)}")

    for src, n in sorted(counts.items()):
        if src in ("ssh", "firewall", "azure_ad", "vpn", "cloudtrail", "suricata"):
            continue
        lines.append(f"{src} events x{n}")

    return lines[:12] or ["Mixed enterprise telemetry"]
