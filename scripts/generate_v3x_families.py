#!/usr/bin/env python3
"""Generate the separate v3x family-B dataset and run the v3 leakage checks."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from publication.common import (  # noqa: E402
    LABELS, ROOT, SCRIPTS, SEED, check_protocol, family_id, read_json,
    read_jsonl, sha256, user_text, write_json, write_jsonl,
)
from argus.constants import SYSTEM_PROMPT  # noqa: E402
from argus.v3_families import generate_all_family_b  # noqa: E402
from argus.v3_render import build_condensed_user_content_v3, build_raw_user_content_v3  # noqa: E402
from validate_v3_leakage import evaluate_file  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--seed", type=int, default=SEED)
    ap.add_argument("--output-dir", type=Path, default=ROOT / "datasets" / "v3x")
    args = ap.parse_args()
    freeze = check_protocol()
    out = args.output_dir
    if (out / "manifest.json").exists():
        raise SystemExit(f"{out} already contains a dataset; refusing to overwrite it")
    out.mkdir(parents=True, exist_ok=True)

    incidents = generate_all_family_b(args.seed)
    files = {}
    for variant, render in (
        ("raw", build_raw_user_content_v3),
        ("condensed", build_condensed_user_content_v3),
    ):
        rows = []
        for inc in incidents:
            rows.append({
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": render(inc)},
                    {"role": "assistant", "content": json.dumps({"attack_type": inc.category}, separators=(",", ":"))},
                ],
                "metadata": {
                    "scenario_id": inc.scenario_id,
                    "category": inc.category,
                    "split": inc.split,
                    "variant": variant,
                    "dataset_version": "v3x",
                    "template_family": family_id("B", inc.category),
                    "source_count": len(inc.source_set()),
                    "sources": sorted(inc.source_set()),
                },
            })
        path = out / f"argus_{variant}_v3x.jsonl"
        write_jsonl(path, rows)
        files[path.name] = {"sha256": sha256(path), "bytes": path.stat().st_size}

    results = []
    old_ids = {r["metadata"]["scenario_id"] for r in read_jsonl(ROOT / "datasets/v3/argus_raw_v3.jsonl")}
    for name in files:
        path = out / name
        result = evaluate_file(path)
        result["path"] = f"datasets/{out.name}/{name}"
        rows = read_jsonl(path)
        explicit = 0
        for r in rows:
            text = user_text(r).lower()
            if any(label.lower() in text for label in LABELS) or re.search(r"\bt\d{4}(?:\.\d{3})?\b", text):
                explicit += 1
            if r["metadata"]["template_family"].lower() in text:
                explicit += 1
        result["case_insensitive_label_or_family_hits"] = explicit
        result["pass_additional"] = explicit == 0
        result["pass_disjoint_ids"] = not (old_ids & {r["metadata"]["scenario_id"] for r in rows})
        results.append(result)

    passed = all(
        all(v for k, v in r.items() if k.startswith("pass_"))
        for r in results
    )
    write_json(out / "leakage_report.json", {"files": results, "overall_pass": passed})
    write_json(out / "manifest.json", {
        "dataset_version": "v3x",
        "family": "B",
        "seed": args.seed,
        "record_count": len(incidents),
        "split_counts": dict(Counter(i.split for i in incidents)),
        "class_counts": dict(Counter(i.category for i in incidents)),
        "files": files,
        "protocol_sha256": freeze["sha256"],
        "generator_sha256": {
            name: sha256(SCRIPTS / name)
            for name in ("argus/v3_families.py", "argus/v3_render.py", "generate_v3x_families.py")
        },
        "notes": [
            "Synthetic family B. Family A remains the unchanged datasets/v3.",
            "Rendered with the unchanged v3 raw and condensed renderers.",
            "Template-family identifiers are metadata only.",
        ],
    })
    print(json.dumps(read_json(out / "leakage_report.json"), indent=2))
    if not passed:
        raise SystemExit("Leakage gate failed")


if __name__ == "__main__":
    main()
