"""v3 attack-scenario generators without class-revealing telemetry strings.

Preserves seed-42 identities, splits, and event structure from v2 while
replacing label-bearing phrases. Does not modify scenarios.py.
"""

from __future__ import annotations

import hashlib
import random
from datetime import datetime

from argus.constants import (
    CATEGORIES,
    EXFIL_DOMAINS,
    MALWARE_NAMES,
    MITRE_BY_CATEGORY,
    SEVERITY_BY_CATEGORY,
)
from argus.identity import base_time, make_identity, ts
from argus.models import Incident, IncidentIdentity, LogEvent
from argus.noise import false_lead_ssh_failure, make_noise_events
from argus.splits import assign_split


def _rng(category: str, index: int, seed: int) -> random.Random:
    digest = hashlib.sha256(f"{seed}:{category}:{index}:scenario".encode()).hexdigest()
    return random.Random(int(digest[:16], 16))


def opaque_incident_id(category: str, index: int, seed: int) -> str:
    digest = hashlib.sha256(f"{seed}:v3id:{category}:{index}".encode()).hexdigest()
    return f"INC-{digest[:12].upper()}"


def legacy_scenario_id(scenario_num: int) -> str:
    return f"ARGUS-{scenario_num:04d}"


def generate_incident_v3(category: str, index: int, seed: int, scenario_num: int) -> Incident:
    split = assign_split(category, index, seed)
    scenario_id = opaque_incident_id(category, index, seed)
    identity = make_identity(category, index, seed)
    base = base_time(category, index, seed)
    rng = _rng(category, index, seed)

    builders = {
        "Benign Activity": _benign,
        "Brute Force": _brute_force,
        "Password Spray": _password_spray,
        "Credential Stuffing": _credential_stuffing,
        "Reconnaissance": _reconnaissance,
        "Privilege Escalation": _privilege_escalation,
        "Defense Evasion": _defense_evasion,
        "Malware Execution": _malware_execution,
        "Data Exfiltration": _data_exfiltration,
        "Insider Threat": _insider_threat,
    }
    events, reasoning = builders[category](identity, base, rng, index)
    events.extend(make_noise_events(identity, base, rng, rng.randint(3, 8), minute_start=30))
    if rng.random() < 0.35:
        events.append(false_lead_ssh_failure(identity, base, rng, minute=45))

    return Incident(
        scenario_id=scenario_id,
        category=category,
        split=split,
        severity=SEVERITY_BY_CATEGORY[category],
        mitre=MITRE_BY_CATEGORY[category],
        confidence=rng.randint(75, 99) if category == "Benign Activity" else rng.randint(82, 99),
        reasoning=reasoning,
        identity=identity,
        events=events,
    )


def _benign(ident: IncidentIdentity, base: datetime, rng: random.Random, idx: int) -> tuple[list[LogEvent], str]:
    events: list[LogEvent] = []
    for i in range(rng.randint(8, 16)):
        stamp = ts(base, rng, i)
        kind = rng.choice(["ssh", "windows_event", "vpn", "m365", "cloudtrail", "apache"])
        if kind == "ssh":
            c = (
                f"{stamp} {ident.primary_host} sshd[{rng.randint(1000, 99999)}]: "
                f"Accepted publickey for {ident.primary_user} from {ident.internal_ip} "
                f"port {rng.randint(40000, 60000)}"
            )
            src = "ssh"
        elif kind == "windows_event":
            c = (
                f'<Event><System><EventID>4624</EventID><TimeCreated SystemTime="{stamp}"/>'
                f'<Computer>{ident.primary_host}</Computer></System><EventData>'
                f'<Data Name="TargetUserName">{ident.primary_user}</Data>'
                f'<Data Name="IpAddress">{ident.internal_ip}</Data>'
                f'<Data Name="LogonType">10</Data></EventData></Event>'
            )
            src = "windows_event"
        elif kind == "vpn":
            c = (
                f"{stamp} VPN-GW user={ident.primary_user} src_ip={ident.internal_ip} "
                f"country={ident.country} action=CONNECT result=SUCCESS"
            )
            src = "vpn"
        elif kind == "m365":
            c = (
                f'{{"creationTime":"{stamp}","userPrincipalName":"{ident.primary_user}@{ident.domain}",'
                f'"operation":"UserLoggedIn","resultStatus":"Success","clientIP":"{ident.internal_ip}"}}'
            )
            src = "m365"
        elif kind == "cloudtrail":
            c = (
                f'{{"eventTime":"{stamp}","eventName":"ConsoleLogin",'
                f'"userIdentity":{{"userName":"{ident.primary_user}"}},'
                f'"sourceIPAddress":"{ident.internal_ip}",'
                f'"responseElements":{{"ConsoleLogin":"Success"}}}}'
            )
            src = "cloudtrail"
        else:
            c = (
                f'{ident.internal_ip} - - [{stamp.replace("T", " ").replace("Z", "")} +0000] '
                f'"GET /dashboard HTTP/1.1" 200 512'
            )
            src = "apache"
        events.append(LogEvent(timestamp=base, source=src, content=c, is_evidence=False))
    reasoning = "Successful routine access without concentrated authentication failures."
    return events, reasoning


def _brute_force(ident: IncidentIdentity, base: datetime, rng: random.Random, idx: int) -> tuple[list[LogEvent], str]:
    target_user = rng.choice(["root", "admin", "ubuntu", ident.primary_user])
    failures = rng.randint(10, 18)
    events: list[LogEvent] = []
    for i in range(failures):
        stamp = ts(base, rng, i // 4)
        events.append(LogEvent(
            timestamp=base,
            source="ssh",
            content=(
                f"{stamp} {ident.primary_host} sshd[{10000 + i}]: "
                f"Failed password for {target_user} from {ident.attacker_ip} port 22"
            ),
            is_evidence=True,
            tags=("auth_failure",),
        ))
    stamp = ts(base, rng, failures // 4 + 1)
    events.append(LogEvent(
        timestamp=base,
        source="suricata",
        content=(
            f"{stamp} suricata[{rng.randint(1000, 9999)}]: "
            f"[**] ET AUTH Volume Spike [**] "
            f"{ident.attacker_ip} -> {ident.primary_host}:22 fail_count={failures}"
        ),
        is_evidence=True,
    ))
    if rng.random() < 0.2:
        stamp = ts(base, rng, failures // 4 + 2)
        events.append(LogEvent(
            timestamp=base,
            source="ssh",
            content=(
                f"{stamp} {ident.primary_host} sshd[{20000}]: "
                f"Accepted password for {target_user} from {ident.attacker_ip} port 22"
            ),
            is_evidence=True,
            tags=("compromise",),
        ))
    reasoning = "Repeated SSH failures from one external host against a single account."
    return events, reasoning


def _password_spray(ident: IncidentIdentity, base: datetime, rng: random.Random, idx: int) -> tuple[list[LogEvent], str]:
    users = list(ident.secondary_users) + [ident.primary_user]
    users = list(dict.fromkeys(users))
    extra = [
        f"{rng.choice(['amy', 'tom', 'nina'])}.{rng.choice(['lee', 'davis', 'white'])}"
        for _ in range(rng.randint(8, 14))
    ]
    users.extend(extra)
    users = users[: rng.randint(12, 20)]
    failures = rng.randint(12, 22)
    events: list[LogEvent] = []
    for i in range(failures):
        user = users[i % len(users)]
        stamp = ts(base, rng, i // 8)
        if i % 2 == 0:
            c = (
                f'{{"creationTime":"{stamp}","userPrincipalName":"{user}@{ident.domain}",'
                f'"operation":"UserLoginFailed","clientIP":"{ident.attacker_ip}","errorNumber":"50126"}}'
            )
            src = "azure_ad"
        else:
            c = (
                f"{stamp} VPN-GW user={user} src_ip={ident.attacker_ip} "
                f"action=AUTH result=FAIL reason=bad_password"
            )
            src = "vpn"
        events.append(LogEvent(timestamp=base, source=src, content=c, is_evidence=True, tags=("spray",)))
    stamp = ts(base, rng, 15)
    events.append(LogEvent(
        timestamp=base,
        source="azure_ad",
        content=(
            f"{stamp} AZURE-AD riskDetection: AuthAnomalyScore "
            f"src={ident.attacker_ip} distinct_users={len(users)}"
        ),
        is_evidence=True,
    ))
    reasoning = "One source failed authentication across many distinct accounts."
    return events, reasoning


def _credential_stuffing(ident: IncidentIdentity, base: datetime, rng: random.Random, idx: int) -> tuple[list[LogEvent], str]:
    events: list[LogEvent] = []
    bot_ips = [ident.attacker_ip] + [
        f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        for _ in range(rng.randint(4, 8))
    ]
    success_user = ident.primary_user
    attempts = rng.randint(12, 20)
    for i in range(attempts):
        user = rng.choice([ident.primary_user, *ident.secondary_users])
        ip = bot_ips[i % len(bot_ips)]
        stamp = ts(base, rng, i // 6)
        status = 401 if rng.random() > 0.12 else 200
        c = (
            f"{stamp} nginx access: POST /api/v1/auth/login HTTP/1.1 {status} "
            f'client={ip} user_agent="HttpClient/2.0" body_user="{user}"'
        )
        events.append(LogEvent(timestamp=base, source="nginx", content=c, is_evidence=True, tags=("stuffing",)))
        if status == 200 and user == success_user:
            stamp2 = ts(base, rng, i // 6 + 1)
            events.append(LogEvent(
                timestamp=base,
                source="m365",
                content=(
                    f'{{"creationTime":"{stamp2}","userPrincipalName":"{user}@{ident.domain}",'
                    f'"operation":"UserLoggedIn","clientIP":"{ip}",'
                    f'"riskDetail":"unfamiliarFeatures"}}'
                ),
                is_evidence=True,
            ))
    reasoning = "Login API attempts from many IPs with scripted clients and mixed 401/200 outcomes."
    return events, reasoning


def _reconnaissance(ident: IncidentIdentity, base: datetime, rng: random.Random, idx: int) -> tuple[list[LogEvent], str]:
    ports = [22, 80, 443, 445, 3389, 8080, 8443, 53, 25, 3306, 5432, 6379]
    events: list[LogEvent] = []
    probes = rng.randint(15, 25)
    for i in range(probes):
        port = ports[i % len(ports)]
        stamp = ts(base, rng, i // 5)
        dst = ident.internal_ip if i % 2 == 0 else ident.secondary_hosts[i % 2]
        events.append(LogEvent(
            timestamp=base,
            source="firewall",
            content=(
                f"{stamp} FW-EDGE action=deny src={ident.attacker_ip} dst={dst} "
                f"dst_port={port} proto=TCP reason=port_probe threshold_exceeded"
            ),
            is_evidence=True,
            tags=("scan",),
        ))
    stamp = ts(base, rng, 20)
    events.append(LogEvent(
        timestamp=base,
        source="suricata",
        content=(
            f"{stamp} suricata: [1:2100498:7] ET SCAN SYN Probe Pattern "
            f"window 1024 [**] {ident.attacker_ip}"
        ),
        is_evidence=True,
    ))
    reasoning = "External host probed many ports with denied connections."
    return events, reasoning


def _privilege_escalation(ident: IncidentIdentity, base: datetime, rng: random.Random, idx: int) -> tuple[list[LogEvent], str]:
    exploit = rng.choice(["patch_helper", "svc_update", "local_tool"])
    events: list[LogEvent] = []
    t0 = ts(base, rng, 0)
    events.append(LogEvent(timestamp=base, source="windows_event", content=(
        f'<Event><System><EventID>4624</EventID><TimeCreated SystemTime="{t0}"/>'
        f'<Computer>{ident.primary_host}</Computer></System><EventData>'
        f'<Data Name="TargetUserName">{ident.primary_user}</Data>'
        f'<Data Name="LogonType">2</Data></EventData></Event>'
    ), is_evidence=True))
    t1 = ts(base, rng, 2)
    events.append(LogEvent(timestamp=base, source="windows_event", content=(
        f'<Event><System><EventID>4672</EventID><TimeCreated SystemTime="{t1}"/>'
        f'<Computer>{ident.primary_host}</Computer></System><EventData>'
        f'<Data Name="SubjectUserName">{ident.primary_user}</Data>'
        f'<Data Name="PrivilegeList">ElevatedToken</Data></EventData></Event>'
    ), is_evidence=True))
    t2 = ts(base, rng, 3)
    events.append(LogEvent(timestamp=base, source="sysmon", content=(
        f'<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>'
        f'<TimeCreated SystemTime="{t2}"/><Computer>{ident.primary_host}</Computer></System>'
        f'<EventData><Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>'
        f'<Data Name="CommandLine">whoami /priv &amp; net localgroup elevated {ident.primary_user} /add</Data>'
        f'<Data Name="ParentImage">C:\\Users\\{ident.primary_user}\\Downloads\\{exploit}.exe</Data>'
        f'<Data Name="User">{ident.primary_host}\\{ident.primary_user}</Data></EventData></Event>'
    ), is_evidence=True))
    t3 = ts(base, rng, 5)
    events.append(LogEvent(timestamp=base, source="windows_event", content=(
        f'<Event><System><EventID>4732</EventID><TimeCreated SystemTime="{t3}"/>'
        f'<Computer>{ident.primary_host}</Computer></System><EventData>'
        f'<Data Name="MemberName">-{ident.primary_host}\\{ident.primary_user}</Data>'
        f'<Data Name="TargetUserName">LocalElevatedGroup</Data></EventData></Event>'
    ), is_evidence=True))
    reasoning = "Local account obtained elevated token and group membership from a download parent process."
    return events, reasoning


def _defense_evasion(ident: IncidentIdentity, base: datetime, rng: random.Random, idx: int) -> tuple[list[LogEvent], str]:
    events: list[LogEvent] = []
    t0 = ts(base, rng, 0)
    events.append(LogEvent(timestamp=base, source="sysmon", content=(
        f'<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>'
        f'<TimeCreated SystemTime="{t0}"/><Computer>{ident.primary_host}</Computer></System>'
        f'<EventData><Data Name="Image">powershell.exe</Data>'
        f'<Data Name="CommandLine">powershell -enc {hashlib.md5(str(idx).encode()).hexdigest()[:40]}...</Data>'
        f'<Data Name="User">{ident.primary_host}\\{ident.primary_user}</Data></EventData></Event>'
    ), is_evidence=True))
    t1 = ts(base, rng, 1)
    events.append(LogEvent(timestamp=base, source="windows_event", content=(
        f'<Event><System><EventID>1102</EventID><TimeCreated SystemTime="{t1}"/>'
        f'<Computer>{ident.primary_host}</Computer></System><EventData>'
        f'<Data Name="SubjectUserName">{ident.primary_user}</Data></EventData></Event>'
    ), is_evidence=True))
    t2 = ts(base, rng, 2)
    events.append(LogEvent(timestamp=base, source="sysmon", content=(
        f'<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>13</EventID>'
        f'<TimeCreated SystemTime="{t2}"/><Computer>{ident.primary_host}</Computer></System>'
        f'<EventData><Data Name="TargetObject">'
        f'HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\ServiceMode</Data>'
        f'<Data Name="Details">DWORD (0x00000001)</Data></EventData></Event>'
    ), is_evidence=True))
    t3 = ts(base, rng, 3)
    events.append(LogEvent(timestamp=base, source="ssh", content=(
        f'{t3} {ident.primary_host} auditd: type=SERVICE_STOP comm="systemd" cmd="stop logging-agent"'
    ), is_evidence=True))
    reasoning = "Encoded PowerShell followed by audit log clear and endpoint protection registry change."
    return events, reasoning


def _malware_execution(ident: IncidentIdentity, base: datetime, rng: random.Random, idx: int) -> tuple[list[LogEvent], str]:
    mal = rng.choice(MALWARE_NAMES)
    events: list[LogEvent] = []
    t0 = ts(base, rng, 0)
    events.append(LogEvent(timestamp=base, source="sysmon", content=(
        f'<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>'
        f'<TimeCreated SystemTime="{t0}"/><Computer>{ident.primary_host}</Computer></System>'
        f'<EventData><Data Name="Image">C:\\Users\\{ident.primary_user}\\AppData\\Local\\Temp\\{mal}</Data>'
        f'<Data Name="CommandLine">"C:\\Users\\{ident.primary_user}\\AppData\\Local\\Temp\\{mal}" /silent</Data>'
        f'<Data Name="ParentImage">C:\\Program Files\\OfficeSuite\\BIN\\DocumentHost.EXE</Data>'
        f'<Data Name="Hashes">SHA256={hashlib.sha256(f"{idx}{mal}".encode()).hexdigest()}</Data>'
        f'</EventData></Event>'
    ), is_evidence=True))
    t1 = ts(base, rng, 2)
    events.append(LogEvent(timestamp=base, source="sysmon", content=(
        f'<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>3</EventID>'
        f'<TimeCreated SystemTime="{t1}"/><Computer>{ident.primary_host}</Computer></System>'
        f'<EventData><Data Name="Image">{mal}</Data>'
        f'<Data Name="DestinationIp">{ident.attacker_ip}</Data>'
        f'<Data Name="DestinationPort">443</Data></EventData></Event>'
    ), is_evidence=True))
    t2 = ts(base, rng, 3)
    events.append(LogEvent(timestamp=base, source="suricata", content=(
        f"{t2} IDS alert: Generic.SuspiciousBinary.{rng.randint(100000, 999999)} "
        f"src={ident.primary_host} dst={ident.attacker_ip} file={mal}"
    ), is_evidence=True))
    reasoning = "Document host spawned a temp binary that opened outbound 443 and hit IDS."
    return events, reasoning


def _data_exfiltration(ident: IncidentIdentity, base: datetime, rng: random.Random, idx: int) -> tuple[list[LogEvent], str]:
    domain = rng.choice(EXFIL_DOMAINS)
    archive = f"customer_records_{idx}.zip"
    bytes_out = rng.randint(500_000_000, 3_500_000_000)
    events: list[LogEvent] = []
    t0 = ts(base, rng, 0)
    events.append(LogEvent(timestamp=base, source="sysmon", content=(
        f'<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>11</EventID>'
        f'<TimeCreated SystemTime="{t0}"/><Computer>{ident.primary_host}</Computer></System>'
        f'<EventData><Data Name="TargetFilename">'
        f'C:\\Users\\{ident.primary_user}\\Documents\\{archive}</Data></EventData></Event>'
    ), is_evidence=True))
    t1 = ts(base, rng, 1)
    events.append(LogEvent(timestamp=base, source="sysmon", content=(
        f'<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>'
        f'<TimeCreated SystemTime="{t1}"/><Computer>{ident.primary_host}</Computer></System>'
        f'<EventData><Data Name="Image">sync_client.exe</Data>'
        f'<Data Name="CommandLine">sync_client copy '
        f'"C:\\Users\\{ident.primary_user}\\Documents\\{archive}" '
        f'remote:{domain}:bucket --transfers 8</Data>'
        f'<Data Name="User">{ident.primary_host}\\{ident.primary_user}</Data></EventData></Event>'
    ), is_evidence=True))
    t2 = ts(base, rng, 2)
    events.append(LogEvent(timestamp=base, source="firewall", content=(
        f"{t2} PROXY-SWG action=allow user={ident.primary_user} dst={domain} "
        f"bytes_sent={bytes_out} url=https://{domain}/upload category=Personal Storage"
    ), is_evidence=True))
    t3 = ts(base, rng, 3)
    events.append(LogEvent(timestamp=base, source="dlp", content=(
        f"{t3} DLP alert: policy=Bulk_Sensitive_Upload user={ident.primary_user} "
        f"file={archive} size_mb={bytes_out // 1_000_000} severity=critical"
    ), is_evidence=True))
    for i in range(rng.randint(3, 5)):
        stamp = ts(base, rng, 4 + i // 10)
        events.append(LogEvent(
            timestamp=base,
            source="firewall",
            content=(
                f"{stamp} PROXY-SWG transfer_segment user={ident.primary_user} "
                f"dst={domain} bytes={rng.randint(5_000_000, 50_000_000)} seq={i}"
            ),
            is_evidence=True,
            tags=("exfil_chunk",),
        ))
    reasoning = "Large archive created then uploaded to external storage with DLP critical alert."
    return events, reasoning


def _insider_threat(ident: IncidentIdentity, base: datetime, rng: random.Random, idx: int) -> tuple[list[LogEvent], str]:
    hr_status = rng.choice(["lifecycle_pending", "role_change", "review_active"])
    events: list[LogEvent] = []
    t0 = ts(base, rng, 0)
    events.append(LogEvent(timestamp=base, source="hr_feed", content=(
        f"{t0} HR-INTEGRATION: employee_id={ident.employee_id} user={ident.primary_user} "
        f"status={hr_status} effective_date=2025-11-15"
    ), is_evidence=True))
    for i in range(rng.randint(3, 5)):
        stamp = ts(base, rng, 1 + i)
        events.append(LogEvent(timestamp=base, source="cloudtrail", content=(
            f'{{"eventTime":"{stamp}","eventName":"GetObject",'
            f'"userIdentity":{{"userName":"{ident.primary_user}"}},'
            f'"requestParameters":{{"bucketName":"prod-customer-data","key":"accounts/part_{i:03d}.csv"}},'
            f'"sourceIPAddress":"{ident.internal_ip}"}}'
        ), is_evidence=True, tags=("insider_s3",)))
    t2 = ts(base, rng, 10)
    events.append(LogEvent(timestamp=base, source="windows_event", content=(
        f'<Event><System><EventID>4663</EventID><TimeCreated SystemTime="{t2}"/>'
        f'<Computer>{ident.primary_host}</Computer></System><EventData>'
        f'<Data Name="SubjectUserName">{ident.primary_user}</Data>'
        f'<Data Name="ObjectName">\\\\{ident.secondary_hosts[0].split(".")[0]}\\Shared\\Q4_forecast.xlsx</Data>'
        f'<Data Name="AccessMask">0x100080</Data></EventData></Event>'
    ), is_evidence=True))
    t3 = ts(base, rng, 12)
    events.append(LogEvent(timestamp=base, source="casb", content=(
        f"{t3} CASB alert: user={ident.primary_user} app=CloudDrive action=mass_download "
        f"files={rng.randint(400, 900)} data_volume_gb={rng.randint(12, 45)} anomaly_score=92"
    ), is_evidence=True))
    reasoning = "Valid user with HR lifecycle flag accessed many sensitive objects and mass-downloaded files."
    return events, reasoning


def generate_all_incidents_v3(seed: int) -> list[tuple[Incident, str]]:
    """Return (incident, legacy_scenario_id) pairs in the same order as v2."""
    pairs: list[tuple[Incident, str]] = []
    scenario_num = 1
    for category, _, _ in CATEGORIES:
        for idx in range(100):
            inc = generate_incident_v3(category, idx, seed, scenario_num)
            pairs.append((inc, legacy_scenario_id(scenario_num)))
            scenario_num += 1
    return pairs
