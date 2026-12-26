"""Deterministic transformations of frozen rendered inputs and consistency checks."""

from __future__ import annotations

import copy
import ipaddress
import json
import random
import re
from collections import Counter
from datetime import datetime, timedelta
from functools import lru_cache

from argus.constants import MITRE_BY_CATEGORY, TLDS
from argus import v3_render as render
from publication.common import DOCS, ROOT, SEED, check_protocol, digest, read_json, sha256

INDIVIDUAL = ("hostname", "ip", "timestamp", "terminology", "formatting", "background")
PRESERVING = (*INDIVIDUAL, "combined")
REMOVAL = ("remove_evidence", "remove_noise")
EXTERNAL_TRANSFORMS = ("compact_json", "ip")
OUT = ROOT / "datasets" / "counterfactuals"

HOST_RE = re.compile(
    r"(?<![A-Za-z0-9_])(ws|srv|laptop|vm|app|fs|dc)-(\d+)\.("
    + "|".join(re.escape(t) for t in TLDS)
    + r")(?![A-Za-z0-9_-])"
)
IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
DATE_RE = re.compile(r"(?<!\d)\d{4}-\d{2}-\d{2}(?!\d)")
TIME_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?")

TERMS = {
    "Accepted password": "Password accepted",
    "Failed password": "Password failed",
    "Accepted publickey": "Publickey accepted",
    "invalid user": "unknown user",
    "Failed Login": "Login failed",
    "Successful Login": "Login successful",
    "wrong password": "incorrect password",
    "probe threshold": "threshold for probes",
    "readiness probe": "probe for readiness",
    "container restarted": "container was restarted",
    "report completed": "report finished",
    "after planned rollout": "following planned rollout",
    "Employee Termination Submitted": "Employee termination request submitted",
    "IDS alert": "IDS warning",
    "DLP alert": "DLP warning",
    "CASB alert": "CASB warning",
    "Authentication failures": "Failed authentication",
    "Background noise events": "Background unrelated events",
    "Failed login": "Login failure",
    "Successful auth": "Successful authentication",
}
CONDENSED_TERMS = {
    "Failed auth events": "Failed authentication events",
    "Distinct usernames": "Unique usernames",
    "Destination ports": "Target ports",
    "Evidence events": "Incident evidence events",
    "Noise events": "Background events",
    "Window minutes": "Window duration in minutes",
}
PROSE_FIELDS = {"description", "message", "msg", "details", "reason"}

INDICATORS = {
    "Benign Activity": r"Accepted (?:password|publickey)|SUCCESS|success|readiness probe|GET /health",
    "Brute Force": r"Failed password|<EventID>4625</EventID>|EventID=4740|locked out",
    "Password Spray": r"Failed password|result=FAIL|UserLoginFailed|FAILURE|INVALID_CREDENTIALS|passwordFingerprint",
    "Credential Stuffing": r"401|POST /|breached_credentials|Failed Login|public_breach_combo_list",
    "Reconnaissance": r"action=deny|conn_state=|dst_port=\d+|id\.resp_p=\d+|ET SCAN",
    "Privilege Escalation": r"<EventID>4672</EventID>|<EventID>4728</EventID>|<EventID>4732</EventID>|euid=0|ADD_USER|Administrators",
    "Defense Evasion": r"<EventID>1102</EventID>|-EncodedCommand|-enc |DisableAntiSpyware|UpdateSink|HISTFILE|falcon-sensor|cleared",
    "Malware Execution": r"\.exe|\.dll|\.js|EndpointSecurity|memory_protection|quarantine",
    "Data Exfiltration": r"bytes(?:_sent)?=\d+|outbound_bytes=\d+|rclone|upload|DNS|zeek dns",
    "Insider Threat": r"GetObject|Termination|effective_date|team_membership|shared_externally|git\.clone|download",
}


def check_amendment() -> dict:
    check_protocol()
    freeze = read_json(DOCS / "PREREGISTRATION_AMENDMENT_1.freeze.json")
    for name, expected in freeze["files"].items():
        if sha256(ROOT / name) != expected:
            raise SystemExit(f"Amendment file differs from frozen checksum: {name}")
    return freeze


@lru_cache(maxsize=1)
def incidents() -> dict:
    from argus.v3_families import generate_all_family_b
    from argus.v3_scenarios import generate_all_incidents_v3

    a = [i for i, _ in generate_all_incidents_v3(SEED)]
    b = generate_all_family_b(SEED)
    return {i.scenario_id: i for i in a + b}


def rng_for(key: str, kind: str) -> random.Random:
    return random.Random(int(digest(f"{SEED}:counterfactual:{kind}:{key}"), 16))


def substitute(text: str, mapping: dict[str, str]) -> str:
    if not mapping:
        return text
    pattern = "|".join(re.escape(k) for k in sorted(mapping, key=lambda x: (-len(x), x)))
    return re.sub(pattern, lambda m: mapping[m.group(0)], text)


def parse_ip(value: str):
    try:
        return ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        return None


def ip_values(text: str) -> list[str]:
    return [m.group(0) for m in IP_RE.finditer(text) if parse_ip(m.group(0)) is not None]


def ip_category(value: str) -> str:
    a = ipaddress.IPv4Address(value)
    groups = [
        ("private", ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")),
        ("loopback", ("127.0.0.0/8",)),
        ("link_local", ("169.254.0.0/16",)),
        ("shared", ("100.64.0.0/10",)),
        ("multicast", ("224.0.0.0/4",)),
        ("reserved", ("240.0.0.0/4",)),
        ("this_network", ("0.0.0.0/8",)),
    ]
    for name, nets in groups:
        if any(a in ipaddress.ip_network(n) for n in nets):
            return name
    if a.is_global:
        return "public"
    # Preserve the specific special-purpose block for other addresses.
    return "special:" + str(ipaddress.ip_network(f"{value}/24", strict=False))


def ip_mapping(values: list[str], key: str) -> dict[str, str]:
    rng = rng_for(key, "ip")
    original = list(dict.fromkeys(values))
    used = set(original)
    mapping = {}
    for value in original:
        category = ip_category(value)
        for _ in range(100000):
            if category == "private":
                choice = rng.randrange(3)
                if choice == 0:
                    first = [10, rng.randrange(256), rng.randrange(256)]
                elif choice == 1:
                    first = [172, rng.randrange(16, 32), rng.randrange(256)]
                else:
                    first = [192, 168, rng.randrange(256)]
                candidate = ".".join(map(str, [*first, rng.randrange(1, 255)]))
            elif category == "public":
                candidate = f"{rng.randrange(1, 224)}.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 255)}"
            else:
                nets = {
                    "loopback": "127.0.0.0/8",
                    "link_local": "169.254.0.0/16",
                    "shared": "100.64.0.0/10",
                    "multicast": "224.0.0.0/4",
                    "reserved": "240.0.0.0/4",
                    "this_network": "0.0.0.0/8",
                }
                net = ipaddress.ip_network(nets.get(category, category.split(":", 1)[-1]))
                candidate = str(net.network_address + rng.randrange(1, net.num_addresses - 1))
            if candidate not in used and ip_category(candidate) == category:
                used.add(candidate)
                mapping[value] = candidate
                break
        else:
            raise ValueError(f"Unable to remap address category {category}")
    return mapping


def replace_ips(text: str, mapping: dict[str, str]) -> str:
    return IP_RE.sub(lambda m: mapping.get(m.group(0), m.group(0)), text)


def host_mapping(text: str, incident) -> dict[str, str]:
    rng = rng_for(incident.scenario_id, "hostname")
    hosts = list(dict.fromkeys(m.group(0) for m in HOST_RE.finditer(text)))
    # Include identity hosts whose short alias appears without a domain.
    known = [incident.identity.primary_host, *incident.identity.secondary_hosts]
    for h in known:
        short = h.split(".")[0]
        if h not in hosts and re.search(r"(?<![A-Za-z0-9_-])" + re.escape(short) + r"(?![A-Za-z0-9_.-])", text):
            hosts.append(h)
    used = set(hosts)
    used_short = {h.split(".")[0] for h in hosts + known}
    mapping = {}
    for h in hosts:
        first, domain = h.split(".", 1)
        kind = first.rsplit("-", 1)[0]
        while True:
            short = f"{kind}-{rng.randrange(100, 1000)}"
            candidate = f"{short}.{domain}"
            if candidate not in used and short not in used_short and short not in text:
                break
        used.add(candidate)
        used_short.add(short)
        mapping[h] = candidate
    return mapping


def replace_hosts(text: str, mapping: dict[str, str]) -> str:
    if not mapping:
        return text
    aliases = dict(mapping)
    for old, new in mapping.items():
        aliases[old.split(".")[0]] = new.split(".")[0]
    pattern = "|".join(re.escape(k) for k in sorted(aliases, key=lambda x: (-len(x), x)))
    rx = re.compile(r"(?<![A-Za-z0-9_])(?:" + pattern + r")(?![A-Za-z0-9_-])")
    return rx.sub(lambda m: aliases[m.group(0)], text)


def shift_dates(text: str, days: int) -> str:
    def change(m):
        try:
            d = datetime.strptime(m.group(0), "%Y-%m-%d")
        except ValueError:
            return m.group(0)
        return (d + timedelta(days=days)).strftime("%Y-%m-%d")
    return DATE_RE.sub(change, text)


def term_replace(text: str, mapping: dict[str, str]) -> tuple[str, int]:
    rx = re.compile(
        r"(?<![A-Za-z0-9_-])(?:" + "|".join(re.escape(k) for k in sorted(mapping, key=len, reverse=True))
        + r")(?![A-Za-z0-9_-])"
    )
    count = 0

    def change(m):
        nonlocal count
        count += 1
        return mapping[m.group(0)]

    return rx.sub(change, text), count


def terminology(text: str, variant: str, reverse: bool = False) -> tuple[str, int]:
    terms = {v: k for k, v in TERMS.items()} if reverse else TERMS
    condensed = {v: k for k, v in CONDENSED_TERMS.items()} if reverse else CONDENSED_TERMS
    total = 0
    out = []
    for line in text.split("\n"):
        n = 0
        if variant == "condensed":
            if ": " in line:
                key, value = line.split(": ", 1)
                if key in condensed:
                    key = condensed[key]
                    n += 1
                if key in ("Noise note",):
                    value, k = term_replace(value, {"unconnected": "unrelated"} if reverse else {"unrelated": "unconnected"})
                    n += k
                line = key + ": " + value
        elif line.lstrip().startswith("{"):
            # Replace only prose string values, preserving the original serialization.
            def json_change(m):
                nonlocal n
                value = json.loads(m.group(2))
                changed, k = term_replace(value, terms)
                n += k
                if not k:
                    return m.group(0)
                return m.group(1) + json.dumps(changed, ensure_ascii=False)
            line = re.sub(
                r'("(?:description|message|msg|details|reason)"\s*:\s*)("(?:[^"\\]|\\.)*")',
                json_change, line,
            )
        elif line.startswith("<Event"):
            # Windows event records contain structured identifiers and commands.
            pass
        else:
            # Protect commands, quoted values, and machine-readable assignments.
            parts = re.split(
                r"""((?:cmd|command|CommandLine|action|exe|process)=(?:"[^"]*"|'[^']*'|\S+)|"[^"]*"|'[^']*'|\b[A-Za-z_][\w.]*=\S+)""",
                line,
            )
            for j in range(0, len(parts), 2):
                parts[j], k = term_replace(parts[j], terms)
                n += k
            line = "".join(parts)
        total += n
        out.append(line)
    return "\n".join(out), total


def complete_json(line: str):
    if not line.lstrip().startswith("{"):
        return None
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    return obj if isinstance(obj, dict) else None


def formatting(text: str, variant: str, reverse: bool = False) -> str:
    out = []
    for line in text.split("\n"):
        obj = complete_json(line)
        if obj is not None:
            if reverse:
                # Original JSON serialization is restored separately by the validator.
                out.append(line)
            else:
                out.append(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
            continue
        if not reverse:
            m = re.fullmatch(r"=== (.+) ===", line)
            if m:
                line = f"--- {m.group(1)} ---"
            elif line.startswith("Primary user: "):
                line = line.replace(" | ", " ; ")
            elif line.startswith("Source counts: "):
                line = line.replace(", ", "; ")
        else:
            m = re.fullmatch(r"--- (.+) ---", line)
            if m:
                line = f"=== {m.group(1)} ==="
            elif line.startswith("Primary user: "):
                line = line.replace(" ; ", " | ")
            elif line.startswith("Source counts: "):
                line = line.replace("; ", ", ")
        out.append(line)
    return "\n".join(out)


def split_raw(text: str) -> tuple[list[str], list[str], list[str]]:
    lines = text.split("\n")
    try:
        s = lines.index("[Event Summary]")
        t = lines.index("[Telemetry Samples]")
    except ValueError as exc:
        raise ValueError("Raw input is missing expected section headers") from exc
    return lines[:s], lines[s + 1:t], lines[t + 1:]


def join_raw(head: list[str], summary: list[str], body: list[str]) -> str:
    return "\n".join([*head, "[Event Summary]", *summary, "[Telemetry Samples]", *body])


def health_events(incident) -> list[str]:
    latest = max(e.timestamp for e in incident.events)
    lines = []
    for j, size in enumerate((256, 257, 258)):
        t = latest + timedelta(milliseconds=j)
        stamp = t.strftime("%Y-%m-%d %H:%M:%S.") + f"{t.microsecond // 1000:03d}"
        lines.append(f'{incident.identity.internal_ip} - - [{stamp} +0000] "GET /health HTTP/1.1" 200 {size}')
    return lines


def background(text: str, variant: str, incident) -> tuple[str, dict]:
    added = health_events(incident)
    missing = []
    if variant == "raw":
        head, summary, body = split_raw(text)
        updated = []
        found = set()
        for line in summary:
            m = re.fullmatch(r"- (Background noise events|apache events) x(\d+)", line)
            if m:
                found.add(m.group(1))
                line = f"- {m.group(1)} x{int(m.group(2)) + 3}"
            updated.append(line)
        missing = [k for k in ("Background noise events", "apache events") if k not in found]
        return join_raw(head, updated, body + added), {"added_lines": added, "absent_summary_counts": missing}

    noise = Counter(e.source for e in incident.events if e.is_noise)
    noise["apache"] += 3
    top = noise.most_common(1)[0][0]
    out = []
    for line in text.split("\n"):
        if line.startswith("Source counts: "):
            counts = parse_counts(line.split(": ", 1)[1])
            counts["apache"] = counts.get("apache", 0) + 3
            line = "Source counts: " + format_counts(counts)
        elif line.startswith("Noise events: "):
            line = f"Noise events: {int(line.split(': ', 1)[1]) + 3}"
        elif line.startswith("Noise note: "):
            m = re.fullmatch(r"Noise note: (\d+) unrelated (.+) events", line)
            if not m:
                raise ValueError("Unexpected condensed noise note")
            line = f"Noise note: {int(m.group(1)) + 3} unrelated {top} events"
        out.append(line)
    return "\n".join(out), {"added_lines": [], "inserted_condensed_events": 3, "absent_summary_counts": missing}


def parse_counts(value: str) -> dict[str, int]:
    if not value or value == "none":
        return {}
    return {k: int(v) for k, v in (part.rsplit("=", 1) for part in value.split(", "))}


def format_counts(counts: dict[str, int]) -> str:
    return ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))


def matching_events(line: str, incident) -> list:
    exact = [e for e in incident.events if e.content == line]
    if exact:
        return exact
    for suffix in (" ... [truncated]", " ..."):
        if line.endswith(suffix):
            prefix = line[:-len(suffix)]
            return [e for e in incident.events if e.content.startswith(prefix)]
    return []


def line_kind(line: str, incident) -> str:
    events = matching_events(line, incident)
    if not events:
        return "unknown"
    if any(e.is_evidence for e in events):
        return "evidence"
    if any(e.is_noise for e in events):
        return "noise"
    return "other"


def condensed_from_events(incident, events: list, evidence_removed: bool) -> list[str]:
    counts = Counter(e.source for e in events)
    fail = sum(
        any(x in e.content for x in ("Failed password", "UserLoginFailed", "result=FAIL", " 401 "))
        for e in events
    )
    users = render._extract_users(events, incident)
    ips = sorted({m.group(0) for e in events for m in render._IP_RE.finditer(e.content)})
    ports = sorted({m.group(1) for e in events for m in render._PORT_RE.finditer(e.content)})
    lines = [
        f"Window minutes: {render._window_minutes(events)}",
        f"Primary host: {incident.identity.primary_host}",
        f"Primary user: {incident.identity.primary_user}",
        f"Internal IP: {incident.identity.internal_ip}",
        f"External IPs observed: {', '.join(ips[:8]) if ips else 'none'}",
        f"Failed auth events: {fail}",
        f"Distinct usernames: {len(users)}",
        f"Destination ports: {', '.join(ports[:12]) if ports else 'none'}",
        "Source counts: " + format_counts(counts),
        f"Evidence events: {sum(e.is_evidence for e in events)}",
        f"Noise events: {sum(e.is_noise for e in events)}",
    ]
    processes = render._process_tokens(events)
    files = render._file_tokens(events)
    if processes:
        lines.append("Process tokens: " + ", ".join(processes[:8]))
    if files:
        lines.append("File tokens: " + ", ".join(files[:6]))
    noise = [e for e in events if e.is_noise]
    if noise:
        top = Counter(e.source for e in noise).most_common(1)[0][0]
        lines.append(f"Noise note: {len(noise)} unrelated {top} events")
    return lines


def removal(text: str, variant: str, incident, kind: str) -> tuple[str, dict]:
    remove_kind = "evidence" if kind == "remove_evidence" else "noise"
    if kind == "remove_evidence":
        retained = [e for e in incident.sorted_events() if e.is_noise and not e.is_evidence]
    else:
        retained = [e for e in incident.sorted_events() if not e.is_noise or e.is_evidence]

    if variant == "condensed":
        lines = text.split("\n")
        if kind == "remove_evidence":
            new = condensed_from_events(incident, retained, True)
            # Preserve the original identity header exactly.
            original = {l.split(": ", 1)[0]: l for l in lines if ": " in l}
            for j, l in enumerate(new):
                key = l.split(": ", 1)[0]
                if key in ("Primary host", "Primary user", "Internal IP") and key in original:
                    new[j] = original[key]
            result = "\n".join([lines[0], *new])
        else:
            out = []
            for l in lines:
                if l.startswith("Source counts: "):
                    l = "Source counts: " + format_counts(Counter(e.source for e in retained))
                elif l.startswith("Noise events: "):
                    l = "Noise events: 0"
                elif l.startswith("Noise note: "):
                    continue
                out.append(l)
            result = "\n".join(out)
        return result, {"removed_events": len(incident.events) - len(retained)}

    head, _, body = split_raw(text)
    kept = []
    removed = []
    unknown = []
    j = 0
    while j < len(body):
        line = body[j]
        if line.startswith("[AGG]"):
            if j + 1 < len(body) and body[j + 1] and not body[j + 1].startswith("[AGG]"):
                following = body[j + 1]
                k = line_kind(following, incident)
                if k == "unknown":
                    unknown.append(following)
                if k == remove_kind:
                    removed.append(following)
                else:
                    kept.extend([line, following])
                j += 2
                continue
            unknown.append(line)
            j += 1
            continue
        if not line:
            kept.append(line)
        else:
            k = line_kind(line, incident)
            if k == "unknown":
                unknown.append(line)
            if k == remove_kind:
                removed.append(line)
            else:
                kept.append(line)
        j += 1
    summary = [f"- {s}" for s in render._source_summaries(retained)] + [""]
    return join_raw(head, summary, kept), {
        "removed_lines": len(removed),
        "removed_events": len(incident.events) - len(retained),
        "unknown_lines": len(unknown),
    }


def transform(text: str, variant: str, incident, kind: str) -> dict:
    details = {}
    status = None
    if kind == "hostname":
        mapping = host_mapping(text, incident)
        result = replace_hosts(text, mapping)
        details = {"mapping": mapping, "changes": len(HOST_RE.findall(text))}
    elif kind == "ip":
        values = ip_values(text)
        mapping = ip_mapping(values, incident.scenario_id)
        result = replace_ips(text, mapping)
        details = {"mapping": mapping, "changes": len(values)}
    elif kind == "timestamp":
        if variant == "condensed" and not DATE_RE.search(text):
            result = text
            status = "not_applicable"
        else:
            result = shift_dates(text, 7)
        details = {"changes": len(DATE_RE.findall(text)) if status is None else 0}
    elif kind == "terminology":
        result, n = terminology(text, variant)
        details = {"changes": n}
    elif kind == "formatting":
        result = formatting(text, variant)
        details = {"changes": sum(a != b for a, b in zip(text.split("\n"), result.split("\n")))}
    elif kind == "background":
        result, details = background(text, variant, incident)
        details["changes"] = 3
    elif kind == "combined":
        result = text
        steps = []
        for step in ("hostname", "ip", "timestamp"):
            current = transform(result, variant, incident, step)
            result = current["text"]
            steps.append({"transformation": step, "details": current["details"]})
        details = {"steps": steps, "changes": sum(s["details"]["changes"] for s in steps)}
    elif kind in REMOVAL:
        result, details = removal(text, variant, incident, kind)
        details["changes"] = details["removed_events"]
    else:
        raise ValueError(f"Unknown transformation: {kind}")
    if status is None:
        status = "changed" if result != text else "unchanged"
    return {"text": result, "status": status, "details": details}


def leakage_cues(text: str, metadata: dict) -> Counter:
    cues = Counter()
    category = metadata.get("category")
    from publication.common import LABELS
    for label in LABELS:
        if label in text:
            cues["category:" + label] += text.count(label)
    for m in re.findall(r"ARGUS-\d{4}", text):
        cues["legacy:" + m] += 1
    for key in ("scenario_id", "legacy_scenario_id"):
        value = metadata.get(key)
        if value and value in text:
            cues[key] += text.count(value)
    if category in MITRE_BY_CATEGORY:
        mitre = MITRE_BY_CATEGORY[category][0]
        if mitre in text:
            cues["mitre:" + mitre] += text.count(mitre)
    return cues


def times(text: str) -> list[datetime]:
    return [datetime.fromisoformat(m.group(0)) for m in TIME_RE.finditer(text)]


def bijection(mapping: dict[str, str]) -> bool:
    return (
        len(set(mapping.values())) == len(mapping)
        and not (set(mapping) & set(mapping.values()))
    )


def restore(original: str, result: dict, variant: str, incident, kind: str) -> str:
    text = result["text"]
    d = result["details"]
    if kind == "hostname":
        return replace_hosts(text, {v: k for k, v in d["mapping"].items()})
    if kind == "ip":
        return replace_ips(text, {v: k for k, v in d["mapping"].items()})
    if kind == "timestamp":
        return text if result["status"] == "not_applicable" else shift_dates(text, -7)
    if kind == "terminology":
        return terminology(text, variant, reverse=True)[0]
    if kind == "formatting":
        restored = formatting(text, variant, reverse=True).split("\n")
        orig = original.split("\n")
        if len(restored) != len(orig):
            return "\n".join(restored)
        for j, (a, b) in enumerate(zip(orig, restored)):
            x, y = complete_json(a), complete_json(b)
            if x is not None and y is not None and x == y and list(x) == list(y):
                restored[j] = a
        return "\n".join(restored)
    if kind == "combined":
        # Reconstruct intermediate original texts to validate each step.
        current = original
        stages = [original]
        for step in ("hostname", "ip", "timestamp"):
            current = transform(current, variant, incident, step)["text"]
            stages.append(current)
        restored = text
        for j in reversed(range(3)):
            step = d["steps"][j]
            restored = restore(
                stages[j],
                {"text": restored, "details": step["details"], "status": "changed" if stages[j] != stages[j + 1] else "unchanged"},
                variant, incident, step["transformation"],
            )
        return restored
    raise ValueError(kind)


def validate(original: str, result: dict, variant: str, incident, kind: str,
             metadata: dict, transformed_metadata: dict | None = None) -> dict:
    text = result["text"]
    d = result["details"]
    checks = {}
    try:
        checks["metadata_preserved"] = transformed_metadata is None or transformed_metadata == metadata
        checks["deterministic"] = transform(original, variant, incident, kind) == result
        before, after = leakage_cues(original, metadata), leakage_cues(text, metadata)
        checks["no_new_leakage"] = not bool(after - before)

        if kind in ("hostname", "ip", "timestamp", "terminology", "formatting", "combined"):
            restored = restore(original, result, variant, incident, kind)
            checks["reversible_and_unrelated_content_preserved"] = restored == original
            checks["line_count_preserved"] = len(original.split("\n")) == len(text.split("\n"))
            pattern = INDICATORS[incident.category]
            checks["class_specific_indicators"] = (
                Counter(re.findall(pattern, original)) == Counter(re.findall(pattern, restored))
            )
            checks["direction_and_ports"] = (
                re.findall(r"->|<-|\b(?:src|dst|src_ip|dst_ip|dst_port|port|id\.orig_[hp]|id\.resp_[hp])\b", original)
                == re.findall(r"->|<-|\b(?:src|dst|src_ip|dst_ip|dst_port|port|id\.orig_[hp]|id\.resp_[hp])\b", text)
            )
            checks["event_ids"] = (
                re.findall(r"<EventID>\d+</EventID>|EventID=\d+", original)
                == re.findall(r"<EventID>\d+</EventID>|EventID=\d+", restored)
            )
            if kind in ("hostname", "ip"):
                mapping = d["mapping"]
                checks["one_to_one_mapping"] = bijection(mapping)
                if kind == "hostname":
                    checks["host_type_and_domain"] = all(
                        a.split("-", 1)[0] == b.split("-", 1)[0]
                        and a.split(".", 1)[1] == b.split(".", 1)[1]
                        for a, b in mapping.items()
                    )
                else:
                    checks["ip_categories"] = all(ip_category(a) == ip_category(b) for a, b in mapping.items())
                    a, b = ip_values(original), ip_values(text)
                    checks["ip_equality_relationships"] = len(a) == len(b) and all(
                        mapping[x] == y for x, y in zip(a, b)
                    )
            if kind == "combined":
                checks["one_to_one_mapping"] = all(
                    bijection(s["details"]["mapping"]) for s in d["steps"] if "mapping" in s["details"]
                )
            a, b = times(original), times(text)
            expected = timedelta(days=7) if kind in ("timestamp", "combined") and result["status"] != "not_applicable" else timedelta(0)
            checks["chronology_and_intervals"] = len(a) == len(b) and all(y - x == expected for x, y in zip(a, b))
            if kind == "formatting":
                checks["truncated_lines_unchanged"] = all(
                    a == b for a, b in zip(original.split("\n"), text.split("\n"))
                    if a.endswith(" ... [truncated]") or a.endswith(" ...")
                )
        elif kind == "background":
            if variant == "raw":
                h1, s1, b1 = split_raw(original)
                h2, s2, b2 = split_raw(text)
                checks["existing_telemetry_preserved"] = h1 == h2 and b2 == b1 + d["added_lines"]
                ok = len(s1) == len(s2)
                for a, b in zip(s1, s2):
                    m = re.fullmatch(r"- (Background noise events|apache events) x(\d+)", a)
                    expected = f"- {m.group(1)} x{int(m.group(2)) + 3}" if m else a
                    ok = ok and b == expected
                checks["counts_updated"] = ok
                checks["neutral_events"] = len(d["added_lines"]) == 3 and all(
                    '"GET /health HTTP/1.1" 200 ' in l for l in d["added_lines"]
                )
            else:
                a = dict(l.split(": ", 1) for l in original.split("\n") if ": " in l)
                b = dict(l.split(": ", 1) for l in text.split("\n") if ": " in l)
                ca, cb = parse_counts(a["Source counts"]), parse_counts(b["Source counts"])
                ca["apache"] = ca.get("apache", 0) + 3
                checks["counts_updated"] = (
                    ca == cb
                    and int(b["Noise events"]) == int(a["Noise events"]) + 3
                )
                allowed = {"Source counts", "Noise events", "Noise note"}
                checks["existing_evidence_preserved"] = (
                    set(a) == set(b) and all(a[k] == b[k] for k in a if k not in allowed)
                )
        elif kind in REMOVAL:
            if variant == "raw":
                h1, _, b1 = split_raw(original)
                h2, s2, b2 = split_raw(text)
                removed = "evidence" if kind == "remove_evidence" else "noise"
                expected = []
                j = 0
                while j < len(b1):
                    l = b1[j]
                    if l.startswith("[AGG]") and j + 1 < len(b1):
                        if line_kind(b1[j + 1], incident) != removed:
                            expected.extend([l, b1[j + 1]])
                        j += 2
                    else:
                        if not l or line_kind(l, incident) != removed:
                            expected.append(l)
                        j += 1
                checks["retained_event_provenance"] = b2 == expected and d.get("unknown_lines", 0) == 0
                checks["identity_header_preserved"] = h1 == h2
                if kind == "remove_evidence":
                    retained = [e for e in incident.sorted_events() if e.is_noise and not e.is_evidence]
                else:
                    retained = [e for e in incident.sorted_events() if not e.is_noise or e.is_evidence]
                checks["derived_summaries"] = s2 == [f"- {s}" for s in render._source_summaries(retained)] + [""]
            else:
                fields = dict(l.split(": ", 1) for l in text.split("\n") if ": " in l)
                if kind == "remove_evidence":
                    retained = [e for e in incident.sorted_events() if e.is_noise and not e.is_evidence]
                    checks["evidence_removed"] = fields.get("Evidence events") == "0"
                    checks["derived_summaries"] = fields == dict(
                        l.split(": ", 1) for l in condensed_from_events(incident, retained, True)
                    )
                else:
                    checks["noise_removed"] = fields.get("Noise events") == "0" and "Noise note" not in fields
                    a = dict(l.split(": ", 1) for l in original.split("\n") if ": " in l)
                    checks["evidence_preserved"] = all(
                        fields.get(k) == v for k, v in a.items()
                        if k not in ("Source counts", "Noise events", "Noise note")
                    )
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        checks["validation_completed"] = False
        return {"valid": False, "checks": checks, "error": str(exc)}
    return {"valid": all(checks.values()), "checks": checks}


def external_transform(record: dict, key: str, kind: str) -> dict:
    from publication.secalertbench_prepare import FIELDS, serialize

    fields = {k: copy.deepcopy(record.get(k)) for k in FIELDS}
    original = serialize(fields)
    mapping = {}
    if kind == "compact_json":
        text = "Alert fields (JSON):\n" + json.dumps(fields, ensure_ascii=False, separators=(",", ":"))
    elif kind == "ip":
        values = []
        for value in fields.values():
            if isinstance(value, str):
                values.extend(ip_values(value))
        mapping = ip_mapping(values, key)
        changed = {k: replace_ips(v, mapping) if isinstance(v, str) else v for k, v in fields.items()}
        text = serialize(changed)
    else:
        raise ValueError(kind)

    parsed = json.loads(text.split("\n", 1)[1])
    checks = {
        "field_order_preserved": list(parsed) == list(fields),
        "no_label_field": "Label" not in parsed,
    }
    if kind == "compact_json":
        checks["parsed_values_preserved"] = parsed == fields
    else:
        inverse = {v: k for k, v in mapping.items()}
        restored = {k: replace_ips(v, inverse) if isinstance(v, str) else v for k, v in parsed.items()}
        checks.update({
            "one_to_one_mapping": bijection(mapping),
            "ip_categories": all(ip_category(a) == ip_category(b) for a, b in mapping.items()),
            "reversible": restored == fields,
            "ip_equality_relationships": all(
                [mapping[x] for x in ip_values(fields[k])] == ip_values(parsed[k])
                for k in fields if isinstance(fields[k], str)
            ),
        })
    return {
        "text": text,
        "status": "changed" if text != original else "unchanged",
        "validation": {"valid": all(checks.values()), "checks": checks},
        "changes": len(mapping) if kind == "ip" else int(text != original),
    }
