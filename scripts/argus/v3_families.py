"""Second synthetic template family (B) for held-out template evaluation.

Each class uses different telemetry from scripts/argus/v3_scenarios.py.
Specifications are frozen in docs/publication/PREREGISTRATION.md.
"""

from __future__ import annotations

import hashlib
import json
import random
from datetime import datetime, timedelta

from argus.constants import CATEGORIES, MITRE_BY_CATEGORY, SEVERITY_BY_CATEGORY
from argus.identity import base_time, make_identity
from argus.models import Incident, LogEvent
from argus.noise import false_lead_ssh_failure, make_noise_events

PER_CLASS = 50


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _rng(*parts) -> random.Random:
    return random.Random(int(_hash(":".join(str(p) for p in parts))[:16], 16))


def split_map(category: str, seed: int) -> dict[int, str]:
    order = list(range(PER_CLASS))
    _rng(seed, category, "familyB", "splits").shuffle(order)
    return {
        idx: ("train" if pos < 40 else "validation" if pos < 45 else "test")
        for pos, idx in enumerate(order)
    }


def generate_all_family_b(seed: int = 42) -> list[Incident]:
    incidents = []
    for category, _, _ in CATEGORIES:
        splits = split_map(category, seed)
        for idx in range(PER_CLASS):
            incidents.append(generate_family_b(category, idx, seed, splits[idx]))
    return incidents


def generate_family_b(category: str, idx: int, seed: int, split: str) -> Incident:
    rng = _rng(seed, category, idx, "familyB", "scenario")
    identity_seed = int(_hash(f"{seed}:familyB:identity")[:8], 16)
    ident = make_identity(category, idx, identity_seed)
    base = base_time(category, idx, identity_seed)
    events: list[LogEvent] = []

    def add(source: str, minute: int, render) -> None:
        t = base + timedelta(minutes=minute, seconds=rng.randint(0, 59), milliseconds=rng.randint(0, 999))
        stamp = t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"
        content = render(stamp)
        if isinstance(content, dict):
            content = json.dumps({"time": stamp, **content}, ensure_ascii=False)
        # Match family A ordering: evidence precedes background noise.
        events.append(LogEvent(timestamp=base, source=source, content=content, is_evidence=category != "Benign Activity"))

    u, host, ip, ext = ident.primary_user, ident.primary_host, ident.internal_ip, ident.attacker_ip
    email = f"{u}@{ident.domain}"

    def accounts(n: int) -> list[str]:
        names = [u, *ident.secondary_users]
        first = ["olga", "liam", "zoe", "noah", "iris", "omar", "lena", "raj", "eva", "sam", "mia", "leo"]
        last = ["khan", "novak", "silva", "berg", "ito", "costa", "reid", "moss"]
        while len(set(names)) < n:
            names.append(f"{rng.choice(first)}.{rng.choice(last)}")
        return list(dict.fromkeys(names))[:n]

    def public_ip() -> str:
        return f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"

    if category == "Benign Activity":
        for i in range(rng.randint(8, 14)):
            kind = rng.choice(["kube", "kube", "google"])
            if kind == "kube":
                msg = rng.choice([
                    f"kubelet readiness probe succeeded pod=inventory-{rng.randint(1, 9)}",
                    f"kubelet scheduled job=nightly-report completed pod=report-{rng.randint(1, 9)}",
                    f"kubelet container restarted after planned rollout pod=catalog-{rng.randint(1, 9)}",
                ])
                add("kubernetes", i, lambda s, msg=msg: f"{s} {host} {msg}")
            else:
                add("google_workspace", i, lambda s: {
                    "application": "login", "event": "login_success", "actor": email,
                    "ip": ip, "login_type": "saml", "is_suspicious": False,
                })
        reasoning = "Scheduled workloads and successful sign-ins from the user's usual address."

    elif category == "Brute Force":
        target = rng.choice(["Administrator", "svc_remote", u])
        n = rng.randint(12, 22)
        for i in range(n):
            add("windows_rdp", i // 5, lambda s: (
                f'<Event><System><EventID>4625</EventID><TimeCreated SystemTime="{s}"/>'
                f"<Computer>{host}</Computer></System><EventData>"
                f'<Data Name="TargetUserName">{target}</Data><Data Name="LogonType">10</Data>'
                f'<Data Name="AuthenticationPackageName">Negotiate</Data>'
                f'<Data Name="Status">0xC000006D</Data><Data Name="SubStatus">0xC000006A</Data>'
                f'<Data Name="IpAddress">{ext}</Data></EventData></Event>'
            ))
        outcome = rng.random()
        if outcome < 0.3:
            add("windows_rdp", 5, lambda s: (
                f"{s} {host} Microsoft-Windows-Security-Auditing EventID=4740 "
                f"A user account was locked out. TargetAccount={target}"
            ))
        elif outcome < 0.5:
            add("windows_rdp", 5, lambda s: (
                f"{s} {host} TerminalServices-LocalSessionManager EventID=21 "
                f"Remote Desktop Services: Session logon succeeded: User={target} Source Network Address={ext}"
            ))
        reasoning = "Many remote desktop password guesses from one address against a single account."

    elif category == "Password Spray":
        users = accounts(rng.randint(12, 20))
        fingerprint = _hash(f"{seed}:{idx}:spray")[:8]
        for i, target in enumerate(users):
            add("okta", i // 3, lambda s, target=target: {
                "eventType": "user.session.start",
                "actor": {"alternateId": f"{target}@{ident.domain}"},
                "client": {"ipAddress": ext, "userAgent": "Mozilla/5.0"},
                "outcome": {"result": "FAILURE", "reason": "INVALID_CREDENTIALS"},
                "debugContext": {"passwordFingerprint": fingerprint},
            })
        reasoning = "One external address tried the same password against many different accounts."

    elif category == "Credential Stuffing":
        users = accounts(rng.randint(5, 9))
        n = rng.randint(12, 20)
        sources = [public_ip() for _ in range(rng.randint(6, 10))]
        for i in range(n):
            target = users[i % len(users)]
            src = sources[i % len(sources)]
            ok = rng.random() < 0.15
            add("auth0", i // 4, lambda s, target=target, src=src, ok=ok: {
                "type": "s" if ok else "fp",
                "description": "Successful Login" if ok else "Failed Login (wrong password)",
                "user_name": f"{target}@{ident.domain}",
                "ip": src,
                "user_agent": rng.choice(["Go-http-client/1.1", "okhttp/4.9", "curl/8.1"]),
                "details": {
                    "riskAssessment": {
                        "breached_credentials": "detected",
                        "credential_pair_origin": "public_breach_combo_list",
                    }
                },
            })
        reasoning = "Distributed addresses replayed username and password pairs from earlier breaches."

    elif category == "Reconnaissance":
        services = [
            (21, "ftp"), (23, "telnet"), (80, "http"), (135, "dce_rpc"), (139, "netbios"),
            (389, "ldap"), (443, "ssl"), (1433, "mssql"), (5900, "vnc"), (9200, "elastic"),
        ]
        targets = [ip, *[f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}" for _ in range(4)]]
        for i in range(rng.randint(16, 26)):
            port, service = services[(i * 3) % len(services)]
            dst = targets[i % len(targets)]
            state = rng.choice(["S0", "REJ", "S0"])
            sport = rng.randint(30000, 65000)
            add("zeek_conn", i // 8, lambda s, port=port, dst=dst, state=state, sport=sport: (
                f"{s} zeek conn id.orig_h={ext} id.orig_p={sport} id.resp_h={dst} "
                f"id.resp_p={port} proto=tcp conn_state={state} history=S orig_bytes=0 resp_bytes=0"
            ))
        reasoning = "An external address sent unanswered connection attempts to many internal hosts and services."

    elif category == "Privilege Escalation":
        binary = rng.choice(["/usr/bin/find", "/usr/bin/vim.basic", "/usr/local/bin/backup_run"])
        uid = rng.randint(1001, 1999)
        add("linux_audit", 0, lambda s: (
            f'{s} {host} type=USER_CMD msg=audit user={u} auid={uid} '
            f'cmd="ls -l {binary}" permissions=-rwsr-xr-x owner=root'
        ))
        add("linux_audit", 1, lambda s: (
            f'{s} {host} type=SYSCALL syscall=execve success=yes auid={uid} uid={uid} euid=0 '
            f'comm="{binary.split("/")[-1]}" exe="{binary}"'
        ))
        add("linux_audit", 2, lambda s: (
            f'{s} {host} type=SYSCALL syscall=setuid success=yes auid={uid} uid=0 euid=0 '
            f'comm="bash" exe="/usr/bin/bash" parent_owner={u}'
        ))
        add("linux_audit", 3, lambda s: (
            f"{s} {host} type=ADD_USER msg=audit auid={uid} uid=0 "
            f"op=adding-user-to-group acct={u} grp=wheel res=success"
        ))
        reasoning = "A standard Linux user used a set-user-ID program to gain root privileges."

    elif category == "Defense Evasion":
        sink = rng.choice(["central-security-sink", "org-log-export", "soc-forwarder"])
        for i, (method, resource) in enumerate([
            ("google.logging.v2.ConfigServiceV2.UpdateSink", f"sinks/{sink} disabled=true"),
            ("v1.compute.instances.setMetadata", f"instances/{host.split('.')[0]} enable-oslogin=FALSE"),
            ("google.logging.v2.ConfigServiceV2.DeleteExclusion", f"exclusions/retain-all"),
        ]):
            add("gcp_audit", i, lambda s, method=method, resource=resource: {
                "logName": "cloudaudit.googleapis.com/activity",
                "protoPayload": {
                    "authenticationInfo": {"principalEmail": email},
                    "methodName": method,
                    "resourceName": resource,
                    "requestMetadata": {"callerIp": ext},
                },
            })
        add("linux_shell", 4, lambda s: (
            f"{s} {host} journal: user={u} process=systemctl action='stop falcon-sensor'; "
            f"process=bash action='unset HISTFILE; history -c'"
        ))
        reasoning = "Cloud logging and endpoint monitoring were disabled and shell history was removed."

    elif category == "Malware Execution":
        app = rng.choice(["PDFConverter", "VideoPlayer", "FontInstaller", "MeetingPlugin"])
        hidden = rng.choice([".cache_agent", ".update_worker", ".helper_daemon"])
        pid = rng.randint(1000, 9000)
        add("macos_endpoint", 0, lambda s: (
            f"{s} {host} EndpointSecurity event=exec user={u} "
            f"executable=/Volumes/{app}/{app}.app/Contents/MacOS/{app} "
            f"signature=unsigned quarantine=com.apple.quarantine downloaded_from=web pid={pid}"
        ))
        add("macos_endpoint", 1, lambda s: (
            f"{s} {host} EndpointSecurity event=create user={u} "
            f"path=/Users/{u}/Library/{hidden} parent_pid={pid}"
        ))
        add("macos_endpoint", 2, lambda s: (
            f"{s} {host} EndpointSecurity event=exec user={u} executable=/Users/{u}/Library/{hidden} "
            f"parent_pid={pid} memory_protection=write_execute target_process=Safari"
        ))
        domain = rng.choice(["cdn-metrics-sync.net", "update-check-node.org", "static-assets-relay.com"])
        for i in range(rng.randint(3, 5)):
            add("macos_endpoint", 3 + i, lambda s: (
                f"{s} {host} NetworkExtension process=/Users/{u}/Library/{hidden} "
                f"remote={domain}:8443 direction=outbound bytes={rng.randint(200, 1800)} interval=periodic"
            ))
        reasoning = "An unsigned downloaded application launched a hidden process that injected into another process and beaconed out."

    elif category == "Data Exfiltration":
        domain = rng.choice(["tunnel-cdn.top", "resolver-sync.xyz", "ns-transfer.info", "query-cache.biz"])
        n = rng.randint(12, 22)
        total = 0
        for i in range(n):
            payload = _hash(f"{seed}:{idx}:dns:{i}")[: rng.randint(32, 60)]
            size = rng.randint(180, 512)
            total += size
            qtype = rng.choice(["TXT", "TXT", "NULL", "CNAME"])
            add("zeek_dns", i // 4, lambda s, payload=payload, size=size, qtype=qtype: (
                f"{s} zeek dns id.orig_h={ip} query={payload}.{domain} qtype_name={qtype} "
                f"rcode_name=NOERROR query_len={size}"
            ))
        queries = rng.randint(20000, 90000)
        add("zeek_dns", 7, lambda s: (
            f"{s} zeek dns_summary id.orig_h={ip} domain={domain} unique_subdomains={queries} "
            f"outbound_bytes={queries * 240} baseline_queries={rng.randint(20, 100)}"
        ))
        reasoning = "An internal host sent a large volume of encoded data through DNS queries to one external domain."

    elif category == "Insider Threat":
        add("workday", 0, lambda s: {
            "event": "Employee Termination Submitted", "worker": email,
            "employee_id": ident.employee_id, "last_working_day": "2025-12-31",
            "destination": "competitor",
        })
        repos = rng.sample(["billing-core", "pricing-engine", "customer-platform", "research-models", "mobile-backend"], 3)
        for i, repo in enumerate(repos):
            add("github_audit", 1 + i, lambda s, repo=repo: {
                "action": "git.clone", "actor": u, "repo": f"enterprise/{repo}",
                "actor_ip": ip, "team_membership": "none", "access": "temporary_exception",
            })
        for i in range(rng.randint(2, 4)):
            doc = rng.choice(["roadmap", "salary_bands", "client_contracts", "design_specs"])
            add("google_drive", 5 + i, lambda s, doc=doc, i=i: {
                "event": "change_user_access", "actor": email,
                "document": f"{doc}_{i}.pdf", "target_user": f"{u.split('.')[0]}.personal@gmail.com",
                "visibility": "shared_externally",
            })
        reasoning = "A departing employee used legitimate access to copy unrelated repositories and share documents with a personal account."

    else:
        raise ValueError(category)

    events.extend(make_noise_events(ident, base, rng, rng.randint(3, 8), minute_start=30))
    if rng.random() < 0.35:
        events.append(false_lead_ssh_failure(ident, base, rng, minute=45))

    return Incident(
        scenario_id="INC-" + _hash(f"{seed}:v3x:familyB:{category}:{idx}")[:12].upper(),
        category=category,
        split=split,
        severity=SEVERITY_BY_CATEGORY[category],
        mitre=MITRE_BY_CATEGORY[category],
        confidence=90,
        reasoning=reasoning,
        identity=ident,
        events=events,
    )
