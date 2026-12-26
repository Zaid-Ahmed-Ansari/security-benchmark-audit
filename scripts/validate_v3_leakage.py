#!/usr/bin/env python3
"""Leakage gate for ARGUS v3 user text.

Exit code 0 only if category/MITRE/ID cues are absent and the audit keyword
rule cannot separate the test set.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

from argus.constants import CATEGORIES, MITRE_BY_CATEGORY  # noqa: E402
from argus.io_utils import read_jsonl  # noqa: E402

CATS = [c[0] for c in CATEGORIES]

# Phrases from the research audit that previously separated classes perfectly.
AUDIT_RULES: list[tuple[str, list[str]]] = [
    ("Password Spray", ["password spray", "t1110.003", "multiaccountauthfailures"]),
    ("Credential Stuffing", ["credential stuffing", "t1110.004", "python-requests"]),
    ("Brute Force", ["ssh bruteforce", "bruteforce", "et scan ssh"]),
    ("Reconnaissance", ["nmap", "t1595", "multi-port probe"]),
    ("Privilege Escalation", ["sedebugprivilege", "t1068", "administrators"]),
    ("Defense Evasion", ["disableantispyware", "t1562", "audit log cleared", "event 1102"]),
    ("Malware Execution", ["winword", "t1204", "trojan.generickd"]),
    ("Data Exfiltration", ["rclone", "t1041", "pii_bulk_upload"]),
    ("Insider Threat", ["t1078", "notice-period", "casb bulk"]),
    ("Benign Activity", ["routine vpn", "no burst authentication", "benign activity"]),
]

# Template-overlap failure threshold: fraction of test normalized templates
# that also appear in train. Large shared skeletons fail the gate.
MAX_TEMPLATE_OVERLAP_FRAC = 0.35
# Keyword rule must not exceed chance + margin on the test split.
MAX_RULE_ACCURACY = 0.20


def user_text(record: dict[str, Any]) -> str:
    return next(m["content"] for m in record["messages"] if m["role"] == "user")


def normalize(text: str) -> str:
    t = text.lower()
    t = re.sub(r"inc-[a-f0-9]+", "ID", t)
    t = re.sub(r"argus-\d+", "LEGACY", t)
    t = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "IP", t)
    t = re.sub(r"\b[a-z]+\.[a-z]+\b", "USER", t)
    t = re.sub(
        r"\b[a-z0-9_.-]+\.(?:corp\.local|internal\.net|acme\.com|globex\.io|"
        r"initech\.local|umbrella\.co)\b",
        "HOST",
        t,
    )
    t = re.sub(r"\d{4}-\d{2}-\d{2}t\d{2}:\d{2}:\d{2}\.\d+z", "TS", t)
    t = re.sub(r"\d+", "N", t)
    t = re.sub(r"\s+", " ", t)
    return t


def rule_predict(text: str) -> str | None:
    tl = text.lower()
    hits: list[str] = []
    for cat, kws in AUDIT_RULES:
        if any(k in tl for k in kws):
            hits.append(cat)
    if len(hits) == 1:
        return hits[0]
    return None


def evaluate_file(path: Path) -> dict[str, Any]:
    records = read_jsonl(path)
    category_hits = 0
    legacy_id_hits = 0
    opaque_id_in_user = 0
    mitre_hits = 0
    mitre_ids = {c: MITRE_BY_CATEGORY[c][0] for c in CATS}

    by_split: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in records:
        by_split[r["metadata"]["split"]].append(r)
        u = user_text(r)
        cat = r["metadata"]["category"]
        if cat in u:
            category_hits += 1
        legacy = r["metadata"].get("legacy_scenario_id", "")
        if legacy and legacy in u:
            legacy_id_hits += 1
        if re.search(r"ARGUS-\d{4}", u):
            legacy_id_hits += 1
        sid = r["metadata"]["scenario_id"]
        if sid in u:
            opaque_id_in_user += 1
        gold_mitre = mitre_ids[cat]
        # Avoid matching T1110 inside T1110.003 when checking absence for spray classes.
        if gold_mitre in u:
            mitre_hits += 1

    # Keyword rule on test
    test = by_split["test"]
    correct = 0
    abstain = 0
    wrong = 0
    for r in test:
        pred = rule_predict(user_text(r))
        gold = r["metadata"]["category"]
        if pred is None:
            abstain += 1
        elif pred == gold:
            correct += 1
        else:
            wrong += 1
    n_test = len(test) or 1
    rule_acc = correct / n_test

    # Template overlap train ∩ test
    train_norms = {normalize(user_text(r)) for r in by_split["train"]}
    test_norms = [normalize(user_text(r)) for r in test]
    unique_test = set(test_norms)
    overlap = train_norms & unique_test
    overlap_frac = (len(overlap) / len(unique_test)) if unique_test else 0.0

    all_norms = [normalize(user_text(r)) for r in records]
    unique_all = len(set(all_norms))

    return {
        "path": str(path),
        "n": len(records),
        "category_string_in_user": category_hits,
        "legacy_or_argus_id_in_user": legacy_id_hits,
        "scenario_id_in_user": opaque_id_in_user,
        "gold_mitre_in_user": mitre_hits,
        "keyword_rule": {
            "test_n": len(test),
            "correct": correct,
            "abstain": abstain,
            "wrong": wrong,
            "accuracy": round(rule_acc, 4),
        },
        "normalized_templates": {
            "unique_of_n": unique_all,
            "n": len(records),
            "train_test_overlap_templates": len(overlap),
            "test_unique_templates": len(unique_test),
            "overlap_frac_of_test_templates": round(overlap_frac, 4),
        },
        "pass_category": category_hits == 0,
        "pass_ids": legacy_id_hits == 0 and opaque_id_in_user == 0,
        "pass_mitre": mitre_hits == 0,
        "pass_rule": rule_acc <= MAX_RULE_ACCURACY,
        "pass_templates": overlap_frac <= MAX_TEMPLATE_OVERLAP_FRAC,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate ARGUS v3 leakage gates")
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "datasets" / "v3",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Output leakage_report.json path (default: data-dir/leakage_report.json)",
    )
    args = parser.parse_args()
    data_dir: Path = args.data_dir
    report_path = args.report or (data_dir / "leakage_report.json")

    files = [
        data_dir / "argus_raw_v3.jsonl",
        data_dir / "argus_condensed_v3.jsonl",
    ]
    results = []
    for f in files:
        if not f.exists():
            print(f"MISSING {f}", file=sys.stderr)
            sys.exit(2)
        results.append(evaluate_file(f))

    overall_pass = all(
        r["pass_category"]
        and r["pass_ids"]
        and r["pass_mitre"]
        and r["pass_rule"]
        and r["pass_templates"]
        for r in results
    )
    report = {
        "max_rule_accuracy": MAX_RULE_ACCURACY,
        "max_template_overlap_frac": MAX_TEMPLATE_OVERLAP_FRAC,
        "files": results,
        "overall_pass": overall_pass,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    if not overall_pass:
        print("LEAKAGE GATE FAILED", file=sys.stderr)
        sys.exit(1)
    print("LEAKAGE GATE PASSED")
    sys.exit(0)


if __name__ == "__main__":
    main()
