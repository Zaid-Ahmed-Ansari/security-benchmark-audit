"""Benign noise and false-lead telemetry."""

from __future__ import annotations

import random
from datetime import datetime

from argus.identity import ts
from argus.models import IncidentIdentity, LogEvent


def make_noise_events(
    identity: IncidentIdentity,
    base: datetime,
    rng: random.Random,
    count: int,
    minute_start: int = 0,
) -> list[LogEvent]:
    events: list[LogEvent] = []
    kinds = ["ssh", "firewall", "apache", "sysmon", "vpn"]
    for i in range(count):
        kind = rng.choice(kinds)
        t = base
        stamp = ts(t, rng, minute_start + i // 3)
        if kind == "ssh":
            user = rng.choice([identity.primary_user, *identity.secondary_users])
            content = (
                f"{stamp} {identity.secondary_hosts[0]} sshd[{rng.randint(1000, 99999)}]: "
                f"Accepted publickey for {user} from {identity.internal_ip} port {rng.randint(40000, 60000)}"
            )
            source = "ssh"
        elif kind == "firewall":
            content = (
                f"{stamp} FW-EDGE action=allow src={identity.internal_ip} "
                f"dst={identity.attacker_ip if rng.random() < 0.3 else identity.secondary_hosts[1]} "
                f"dst_port={rng.choice([443, 80, 53])} proto=TCP bytes={rng.randint(500, 9000)}"
            )
            source = "firewall"
        elif kind == "apache":
            content = (
                f'{identity.internal_ip} - - [{stamp.replace("T", " ").replace("Z", "")} +0000] '
                f'"GET /health HTTP/1.1" 200 {rng.randint(200, 800)}'
            )
            source = "apache"
        elif kind == "sysmon":
            content = (
                f'<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>'
                f'<TimeCreated SystemTime="{stamp}"/><Computer>{identity.primary_host}</Computer></System>'
                f'<EventData><Data Name="Image">C:\\Windows\\System32\\svchost.exe</Data>'
                f'<Data Name="User">NT AUTHORITY\\SYSTEM</Data></EventData></Event>'
            )
            source = "sysmon"
        else:
            content = (
                f"{stamp} VPN-GW user={identity.primary_user} src_ip={identity.internal_ip} "
                f"country={identity.country} action=CONNECT result=SUCCESS"
            )
            source = "vpn"
        events.append(LogEvent(timestamp=t, source=source, content=content, is_noise=True, is_evidence=False))
    return events


def false_lead_ssh_failure(identity: IncidentIdentity, base: datetime, rng: random.Random, minute: int) -> LogEvent:
    stamp = ts(base, rng, minute)
    external = f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    content = (
        f"{stamp} {identity.primary_host} sshd[{rng.randint(1000, 99999)}]: "
        f"Failed password for invalid user guest from {external} port 22"
    )
    return LogEvent(timestamp=base, source="ssh", content=content, is_noise=True, is_evidence=False, tags=("false_lead",))
