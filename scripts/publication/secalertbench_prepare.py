#!/usr/bin/env python3
"""Download pinned SecAlertBench data and prepare a deterministic local sample.

All record-level external content stays under data/external/secalertbench/.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sys
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from publication.common import (  # noqa: E402
    BINARY, EXTERNAL, SEED, check_protocol, digest, read_json, sha256,
    write_json, write_jsonl,
)
from publication.template_audit import UnionFind, near_duplicates  # noqa: E402

COMMIT = "42a84889fda912ca432c994924a1ccd4b9df6274"
REPO = "https://github.com/Dxsssu/SecAlertBench"
REMOTE = {
    "secalertbench.json": "0x02. Processed SecAlertBench Dataset/secalertbench.json",
    "README.md": "README.md",
    "run_rq1_transformers_test_eval.py": "0x03. Evaluation Scripts/RQ1/run_rq1_transformers_test_eval.py",
}
FIELDS = [
    "attack_type", "dip", "host", "method", "rule_name", "rsp_body",
    "kill_chain_all", "proto", "xff", "dport", "rsp_status", "parameter",
    "sip", "rsp_header", "uri", "req_header", "req_body", "sport",
]
ABLATIONS = {
    "none": [],
    "no_rule_name": ["rule_name"],
    "no_attack_type": ["attack_type"],
    "no_rule_name_attack_type": ["rule_name", "attack_type"],
}
BINARY_PROMPT = """<task description>
You will be given one network alert record and your task is to classify the alert into one of two labels:
- Attack: The alert indicates a real malicious activity, an attack attempt, or other security-threatening actions.
- Non-Attack: The alert does not indicate a real attack. It may correspond to benign traffic, normal operations, false positives, or informational events.
<constraints>
Do not output explanations or any additional text.
Return ONLY valid JSON: {"attack_type":"Attack"} or {"attack_type":"Non-Attack"}."""


def serialize(record: dict, exclude: list[str] | tuple = ()) -> str:
    fields = {k: record.get(k) for k in FIELDS if k not in exclude}
    return "Alert fields (JSON):\n" + json.dumps(fields, ensure_ascii=False, indent=2)


def content_key(record: dict) -> str:
    """Duplicate-detection text excluding randomized addresses and source ports."""
    return json.dumps(
        {k: record.get(k) for k in FIELDS if k not in ("sip", "dip", "sport")},
        ensure_ascii=False, sort_keys=True,
    )


def download(path: Path, remote: str) -> None:
    import ssl
    try:
        import certifi
        context = ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        context = ssl.create_default_context()
    url = f"https://raw.githubusercontent.com/Dxsssu/SecAlertBench/{COMMIT}/" + quote(remote)
    with urllib.request.urlopen(url, timeout=120, context=context) as response:
        data = response.read()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def build_splits(records: list[dict], strict_groups: list[str]) -> dict:
    from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold
    import numpy as np

    y = [r["Label"] for r in records]
    x = np.zeros(len(records))
    rules = [r["rule_name"] for r in records]
    out = {}
    splitters = {
        "random": (StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED), None),
        "grouped": (StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED), rules),
        "strict": (StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED), strict_groups),
    }
    for name, (splitter, groups) in splitters.items():
        folds = []
        for train, test in splitter.split(x, y, groups):
            train, test = [int(i) for i in train], [int(i) for i in test]
            if groups is not None:
                assert not ({groups[i] for i in train} & {groups[i] for i in test})
            folds.append({"train": train, "test": test})
        out[name] = folds
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--offline", action="store_true", help="Use previously downloaded files")
    args = ap.parse_args()
    freeze = check_protocol()
    EXTERNAL.mkdir(parents=True, exist_ok=True)

    manifest_path = EXTERNAL / "manifest.json"
    previous = read_json(manifest_path) if manifest_path.exists() else None
    for name, remote in REMOTE.items():
        path = EXTERNAL / "original" / name
        if not path.exists():
            if args.offline:
                raise SystemExit(f"Missing {path}")
            download(path, remote)

    source = EXTERNAL / "original" / "secalertbench.json"
    if previous and previous["source_files"]["secalertbench.json"] != sha256(source):
        raise SystemExit("External source checksum changed")

    data = read_json(source)
    if len(data) != 8322:
        raise SystemExit(f"Unexpected record count: {len(data)}")
    unexpected = set().union(*(set(r) for r in data)) - set(FIELDS) - {"Label"}
    if unexpected:
        raise SystemExit(f"Unexpected fields: {sorted(unexpected)}")
    counts = Counter(r["Label"] for r in data)
    if set(counts) != set(BINARY):
        raise SystemExit(f"Unexpected labels: {counts}")

    rng = random.Random(SEED)
    chosen = []
    for label in BINARY:
        chosen.extend(rng.sample([i for i, r in enumerate(data) if r["Label"] == label], 1000))
    rng.shuffle(chosen)
    records = [data[i] for i in chosen]
    ids = [f"SAB-{i:05d}" for i in chosen]

    keys = [content_key(r) for r in records]
    nd = near_duplicates(keys)
    uf = UnionFind(len(records))
    first_rule = {}
    first_key = {}
    for i, r in enumerate(records):
        rule = r["rule_name"]
        if rule in first_rule:
            uf.union(i, first_rule[rule])
        else:
            first_rule[rule] = i
        k = digest(keys[i])
        if k in first_key:
            uf.union(i, first_key[k])
        else:
            first_key[k] = i
    for i, j, _ in nd["pairs"]:
        uf.union(i, j)
    strict = [f"S{uf.find(i):04d}" for i in range(len(records))]
    splits = build_splits(records, strict)

    rows = []
    qwen = []
    for i, r in enumerate(records):
        text = serialize(r)
        if re.search(r'"Label"\s*:', text):
            raise SystemExit("Label field found in model input")
        rows.append({
            "id": ids[i],
            "source_index": chosen[i],
            "label": r["Label"],
            "rule_name": r["rule_name"],
            "strict_group": strict[i],
            "content_sha256": digest(keys[i]),
            "record": {k: r.get(k) for k in FIELDS},
        })
        qwen.append({
            "messages": [
                {"role": "system", "content": BINARY_PROMPT},
                {"role": "user", "content": text},
            ],
            "metadata": {
                "scenario_id": ids[i],
                "category": r["Label"],
                "split": "test",
                "variant": "binary",
                "dataset_version": "secalertbench",
            },
        })

    write_jsonl(EXTERNAL / "sample.jsonl", rows)
    write_jsonl(EXTERNAL / "qwen_binary.jsonl", qwen)
    write_json(EXTERNAL / "split_manifest.json", {
        "ids": ids,
        "folds": splits,
    })

    overlap = {}
    for name, folds in splits.items():
        stats = Counter()
        for fold in folds:
            train, test = fold["train"], fold["test"]
            train_set = set(train)
            train_rules = {records[i]["rule_name"] for i in train}
            train_keys = {keys[i] for i in train}
            near = set()
            test_set = set(test)
            for i, j, _ in nd["pairs"]:
                if i in train_set and j in test_set:
                    near.add(j)
                elif j in train_set and i in test_set:
                    near.add(i)
            stats["test_rule_seen"] += sum(records[i]["rule_name"] in train_rules for i in test)
            stats["test_content_duplicate"] += sum(keys[i] in train_keys for i in test)
            stats["test_near_duplicate"] += len(near)
        overlap[name] = dict(stats)

    rule_labels = defaultdict(set)
    for r in data:
        rule_labels[r["rule_name"]].add(r["Label"])

    manifest = {
        "dataset": "SecAlertBench",
        "repository": REPO,
        "commit": COMMIT,
        "license": None,
        "usage": "Local research evaluation only; do not redistribute.",
        "seed": SEED,
        "source_count": len(data),
        "source_label_counts": dict(counts),
        "source_rule_count": len(rule_labels),
        "source_rules_with_both_labels": sum(len(v) == 2 for v in rule_labels.values()),
        "sample_count": len(records),
        "sample_label_counts": dict(Counter(r["Label"] for r in records)),
        "sample_rule_count": len({r["rule_name"] for r in records}),
        "strict_group_count": len(set(strict)),
        "largest_strict_group": max(Counter(strict).values()),
        "near_duplicate_pairs": len(nd["pairs"]),
        "content_duplicate_records": len(keys) - len(set(keys)),
        "fields": FIELDS,
        "excluded_fields": ["Label"],
        "overlap": overlap,
        "source_files": {name: sha256(EXTERNAL / "original" / name) for name in REMOTE},
        "prepared_files": {
            name: sha256(EXTERNAL / name)
            for name in ("sample.jsonl", "qwen_binary.jsonl", "split_manifest.json")
        },
        "protocol_sha256": freeze["sha256"],
    }
    write_json(manifest_path, manifest)
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
