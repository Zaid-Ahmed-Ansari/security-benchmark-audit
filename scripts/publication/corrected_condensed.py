"""Condensed representation derived only from observable telemetry."""

from __future__ import annotations

import copy
import re
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from argus import v3_render as render
from argus.constants import CONDENSED_MAX_TOKENS
from argus.truncate import enforce_token_budget, smart_truncate
from publication import counterfactuals as cf
from publication.common import (
    DOCS, LABELS, ROOT, check_protocol, digest, family_id, load_family,
    read_json, rel, sha256, user_text, write_json, write_jsonl,
)
from validate_v3_leakage import normalize

OUT = ROOT / "datasets" / "corrected_condensed"
GENERATOR_FIELDS = re.compile(
    r"(?m)^(?:Evidence events:|Noise events:|Noise note:|- Background noise events)"
)


def check_amendment() -> dict:
    check_protocol()
    freeze = read_json(DOCS / "PREREGISTRATION_AMENDMENT_2.freeze.json")
    for name, expected in freeze["files"].items():
        if sha256(ROOT / name) != expected:
            raise SystemExit(f"Amendment 2 differs from frozen checksum: {name}")
    return freeze


@dataclass(frozen=True)
class ObservedEvent:
    timestamp: datetime
    source: str
    content: str


@dataclass(frozen=True)
class ObservedIncident:
    primary_host: str
    primary_user: str
    internal_ip: str
    events: tuple[ObservedEvent, ...]


def observe(incident) -> ObservedIncident:
    """Copy observable fields without labels, flags, or tags."""
    return ObservedIncident(
        primary_host=incident.identity.primary_host,
        primary_user=incident.identity.primary_user,
        internal_ip=incident.identity.internal_ip,
        events=tuple(
            ObservedEvent(e.timestamp, e.source, e.content)
            for e in incident.sorted_events()
        ),
    )


def render_observed(observed: ObservedIncident) -> str:
    events = sorted(observed.events, key=lambda e: e.timestamp)
    users = set()
    for e in events:
        users.update(m.group(1).split("@")[0] for m in render._USER_RE.finditer(e.content))
    if not users:
        users.add(observed.primary_user)
    ips = sorted({m.group(0) for e in events for m in render._IP_RE.finditer(e.content)})
    ports = sorted({m.group(1) for e in events for m in render._PORT_RE.finditer(e.content)})
    failures = sum(
        any(x in e.content for x in ("Failed password", "UserLoginFailed", "result=FAIL", " 401 "))
        for e in events
    )
    counts = Counter(e.source for e in events)
    sections = [
        "=== INCIDENT SUMMARY ===",
        f"Window minutes: {render._window_minutes(events)}",
        f"Primary host: {observed.primary_host}",
        f"Primary user: {observed.primary_user}",
        f"Internal IP: {observed.internal_ip}",
        f"External IPs observed: {', '.join(ips[:8]) if ips else 'none'}",
        f"Failed auth events: {failures}",
        f"Distinct usernames: {len(users)}",
        f"Destination ports: {', '.join(ports[:12]) if ports else 'none'}",
        "Source counts: " + cf.format_counts(counts),
        f"Total events: {len(events)}",
    ]
    processes = render._process_tokens(events)
    files = render._file_tokens(events)
    if processes:
        sections.append("Process tokens: " + ", ".join(processes[:8]))
    if files:
        sections.append("File tokens: " + ", ".join(files[:6]))
    text = "\n".join(sections)
    return enforce_token_budget(
        text, CONDENSED_MAX_TOKENS,
        regenerate=lambda: smart_truncate(text, CONDENSED_MAX_TOKENS),
    )


def corrected(incident) -> str:
    return render_observed(observe(incident))


def strip_raw_noise(text: str) -> str:
    head, summary, body = cf.split_raw(text)
    summary = [line for line in summary if not re.fullmatch(r"- Background noise events x\d+", line)]
    return cf.join_raw(head, summary, body)


def transformed(incident, kind: str) -> dict:
    original = corrected(incident)
    if kind == "hostname":
        # Build the mapping from all observable hostnames in the incident.
        visible = "\n".join([incident.identity.primary_host, *[e.content for e in incident.events]])
        view = SimpleNamespace(
            scenario_id=incident.scenario_id,
            identity=SimpleNamespace(primary_host=incident.identity.primary_host, secondary_hosts=()),
        )
        mapping = cf.host_mapping(visible, view)
        text = cf.replace_hosts(original, mapping)
    elif kind == "ip":
        visible = "\n".join([incident.identity.internal_ip, *[e.content for e in incident.events]])
        text = cf.replace_ips(original, cf.ip_mapping(cf.ip_values(visible), incident.scenario_id))
    elif kind == "timestamp":
        text = cf.shift_dates(original, 7)
    elif kind == "terminology":
        text, _ = cf.terminology(original, "condensed")
    elif kind == "formatting":
        text = cf.formatting(original, "condensed")
    elif kind == "background":
        obs = observe(incident)
        latest = max(e.timestamp for e in obs.events)
        added = tuple(
            ObservedEvent(latest + timedelta(milliseconds=j), "apache", line)
            for j, line in enumerate(cf.health_events(incident), 1)
        )
        text = render_observed(ObservedIncident(
            obs.primary_host, obs.primary_user, obs.internal_ip, obs.events + added
        ))
    elif kind == "combined":
        # Apply the same transformations sequentially to the rendered text.
        visible = "\n".join([incident.identity.primary_host, incident.identity.internal_ip,
                             *[e.content for e in incident.events]])
        view = SimpleNamespace(
            scenario_id=incident.scenario_id,
            identity=SimpleNamespace(primary_host=incident.identity.primary_host, secondary_hosts=()),
        )
        text = cf.replace_hosts(original, cf.host_mapping(visible, view))
        text = cf.replace_ips(text, cf.ip_mapping(cf.ip_values(visible), incident.scenario_id))
        text = cf.shift_dates(text, 7)
    elif kind in cf.REMOVAL:
        # Generator annotations define the intervention only; they are not rendered.
        if kind == "remove_evidence":
            retained = [e for e in incident.sorted_events() if e.is_noise and not e.is_evidence]
        else:
            retained = [e for e in incident.sorted_events() if not e.is_noise or e.is_evidence]
        obs = observe(incident)
        text = render_observed(ObservedIncident(
            obs.primary_host, obs.primary_user, obs.internal_ip,
            tuple(ObservedEvent(e.timestamp, e.source, e.content) for e in retained),
        ))
    else:
        raise ValueError(kind)
    status = "changed" if text != original else "unchanged"
    if kind == "timestamp" and not cf.DATE_RE.search(original):
        status = "not_applicable"
    return {"text": text, "status": status}


def load_corrected(family: str) -> list[dict]:
    manifest = read_json(OUT / "manifest.json")
    name = f"argus_condensed_{'v3' if family == 'A' else 'v3x'}_corrected.jsonl"
    path = OUT / name
    if sha256(path) != manifest["files"][rel(path)]:
        raise SystemExit(f"Corrected dataset checksum mismatch: {path}")
    from publication.common import read_jsonl
    return read_jsonl(path)


def main() -> None:
    freeze = check_amendment()
    if (OUT / "manifest.json").exists():
        raise SystemExit(f"{OUT} already exists; refusing to overwrite it")
    inc = cf.incidents()
    files = []
    audit = {"families": {}, "invariance_failures": [], "generator_field_hits": 0,
             "explicit_label_or_identifier_hits": 0}
    all_rows = []
    for family, version in (("A", "v3"), ("B", "v3x")):
        original = load_family(family, "condensed")
        rows = []
        counts = Counter()
        for base in original:
            i = base["metadata"]["scenario_id"]
            incident = inc[i]
            if render.build_condensed_user_content_v3(incident) != user_text(base):
                raise SystemExit(f"Original condensed input does not reproduce: {i}")
            text = corrected(incident)
            altered = copy.deepcopy(incident)
            # Change every hidden annotation while retaining observable telemetry.
            from dataclasses import replace
            altered = replace(
                altered,
                category="changed",
                scenario_id="changed",
                severity="changed",
                mitre=[],
                reasoning="changed",
                events=tuple(
                    replace(e, is_evidence=not e.is_evidence, is_noise=not e.is_noise, tags=("changed",))
                    for e in altered.events
                ),
            )
            if corrected(altered) != text:
                audit["invariance_failures"].append(i)
            audit["generator_field_hits"] += bool(GENERATOR_FIELDS.search(text))
            audit["explicit_label_or_identifier_hits"] += bool(cf.leakage_cues(text, base["metadata"]))
            row = copy.deepcopy(base)
            for m in row["messages"]:
                if m["role"] == "user":
                    m["content"] = text
            row["metadata"]["variant"] = "condensed_corrected"
            rows.append(row)
            benign = base["metadata"]["category"] == "Benign Activity"
            counts["n"] += 1
            counts["benign"] += benign
            counts["original_zero_evidence"] += "\nEvidence events: 0\n" in user_text(base)
            counts["changed_from_original"] += text != user_text(base)
        path = OUT / f"argus_condensed_{version}_corrected.jsonl"
        write_jsonl(path, rows)
        files.append(path)
        audit["families"][family] = dict(counts)
        all_rows.extend(rows)

    variants = []
    failures = []
    samples = read_json(DOCS / "AMENDMENT_1_samples.json")
    for kind in (*cf.PRESERVING, *cf.REMOVAL):
        for s in samples["synthetic"]:
            if kind in cf.REMOVAL and s["category"] == "Benign Activity":
                continue
            i, family = s["id"], s["family"]
            incident = inc[i]
            original = corrected(incident)
            result = transformed(incident, kind)
            text = result["text"]
            checks = {
                "deterministic": transformed(incident, kind) == result,
                "no_generator_fields": not bool(GENERATOR_FIELDS.search(text)),
                "no_new_explicit_leakage": not bool(
                    cf.leakage_cues(text, {"category": s["category"], "scenario_id": i})
                    - cf.leakage_cues(original, {"category": s["category"], "scenario_id": i})
                ),
            }
            if kind in ("hostname", "ip", "timestamp", "terminology", "formatting", "combined"):
                checks["same_fields"] = (
                    [l.split(": ", 1)[0] for l in original.splitlines()[1:]]
                    == [l.split(": ", 1)[0] for l in text.splitlines()[1:]]
                    or kind in ("terminology", "formatting")
                )
                checks["ip_categories_preserved"] = (
                    kind not in ("ip", "combined")
                    or [cf.ip_category(x) for x in cf.ip_values(original)]
                    == [cf.ip_category(x) for x in cf.ip_values(text)]
                )
            valid = all(checks.values())
            vid = f"{i}::condensed_corrected::{kind}"
            if not valid:
                failures.append(vid)
            variants.append({
                "variant_id": vid, "id": i, "family": family,
                "representation": "condensed_corrected", "category": s["category"],
                "cluster": family_id(family, s["category"]), "transformation": kind,
                "status": result["status"], "original_text": original,
                "transformed_text": text, "original_sha256": digest(original),
                "transformed_sha256": digest(text),
                "validation": {"valid": valid, "checks": checks},
            })
    path = OUT / "counterfactuals.jsonl"
    write_jsonl(path, variants)
    files.append(path)
    audit["variants"] = len(variants)
    audit["variant_failures"] = failures

    from publication.template_audit import duplicate_summary, near_duplicates, synthetic_splits
    a = [r for r in all_rows if r["metadata"]["dataset_version"] == "v3"]
    b = [r for r in all_rows if r["metadata"]["dataset_version"] == "v3x"]
    texts = [user_text(r) for r in all_rows]
    nd = near_duplicates(texts)
    index = {r["metadata"]["scenario_id"]: j for j, r in enumerate(all_rows)}
    adjacent = {}
    for x, y, _ in nd["pairs"]:
        adjacent.setdefault(x, set()).add(y)
        adjacent.setdefault(y, set()).add(x)
    audit["duplicates"] = duplicate_summary(texts)
    audit["cross_family_near_duplicate_pairs"] = sum(
        (x < len(a)) != (y < len(a)) for x, y, _ in nd["pairs"]
    )
    audit["splits"] = {}
    for name, sp in synthetic_splits(a, b).items():
        train = {index[i] for i in sp["train"]}
        test = [index[i] for i in sp["test"]]
        audit["splits"][name] = {
            "test_n": len(test),
            "literal_duplicates": sum(texts[j] in {texts[k] for k in train} for j in test),
            "normalized_duplicates": sum(
                normalize(texts[j]) in {normalize(texts[k]) for k in train} for j in test
            ),
            "near_duplicates": sum(bool(adjacent.get(j, set()) & train) for j in test),
        }

    raw = {}
    for family in ("A", "B"):
        rows = load_family(family, "raw")
        raw[family] = {
            "n": len(rows),
            "with_noise_count": sum(
                bool(re.search(r"(?m)^- Background noise events x\d+$", user_text(r))) for r in rows
            ),
            "without_identity_header": sum("Primary user:" not in user_text(r) for r in rows),
            "with_truncated_lines": sum(
                any(l.endswith(" ... [truncated]") or l.endswith(" ...") for l in user_text(r).splitlines())
                for r in rows
            ),
        }
    audit["raw"] = raw
    audit["pass"] = not (
        audit["invariance_failures"] or audit["generator_field_hits"]
        or audit["explicit_label_or_identifier_hits"] or failures
    )
    path = OUT / "audit.json"
    write_json(path, audit)
    files.append(path)
    write_json(OUT / "manifest.json", {
        "version": "corrected_condensed_v1",
        "amendment_sha256": freeze["sha256"],
        "renderer_sha256": sha256(Path(__file__)),
        "files": {rel(p): sha256(p) for p in files},
        "counts": {"A": len(a), "B": len(b), "counterfactuals": len(variants)},
    })
    print(f"Generated corrected datasets; audit pass={audit['pass']}")
    if not audit["pass"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
