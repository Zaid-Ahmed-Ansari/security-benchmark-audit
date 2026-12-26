#!/usr/bin/env python3
"""Generate ARGUS v3 raw and condensed JSONL without label leakage in user text.

Writes only under datasets/v3/. Does not modify datasets/v2/.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

from argus.constants import DEFAULT_SEED, SYSTEM_PROMPT  # noqa: E402
from argus.io_utils import write_jsonl  # noqa: E402
from argus.v3_render import (  # noqa: E402
    build_condensed_user_content_v3,
    build_raw_user_content_v3,
)
from argus.v3_scenarios import generate_all_incidents_v3  # noqa: E402


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _record(incident, user: str, variant: str, legacy_id: str) -> dict[str, Any]:
    assistant = json.dumps(
        {"attack_type": incident.category},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return {
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user},
            {"role": "assistant", "content": assistant},
        ],
        "metadata": {
            "scenario_id": incident.scenario_id,
            "legacy_scenario_id": legacy_id,
            "category": incident.category,
            "split": incident.split,
            "variant": variant,
            "dataset_version": "v3",
            "source_count": len(incident.source_set()),
            "sources": sorted(incident.source_set()),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate ARGUS v3 clean datasets")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "datasets" / "v3",
    )
    args = parser.parse_args()
    out_dir: Path = args.output_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    pairs = generate_all_incidents_v3(args.seed)
    raw_records = []
    condensed_records = []
    split_counts: dict[str, int] = {"train": 0, "validation": 0, "test": 0}
    class_counts: dict[str, int] = {}

    for incident, legacy_id in pairs:
        raw_records.append(
            _record(incident, build_raw_user_content_v3(incident), "raw", legacy_id)
        )
        condensed_records.append(
            _record(
                incident,
                build_condensed_user_content_v3(incident),
                "condensed",
                legacy_id,
            )
        )
        split_counts[incident.split] = split_counts.get(incident.split, 0) + 1
        class_counts[incident.category] = class_counts.get(incident.category, 0) + 1

    raw_path = out_dir / "argus_raw_v3.jsonl"
    con_path = out_dir / "argus_condensed_v3.jsonl"
    write_jsonl(raw_path, raw_records)
    write_jsonl(con_path, condensed_records)

    manifest = {
        "dataset_version": "v3",
        "seed": args.seed,
        "record_count": len(raw_records),
        "split_counts": split_counts,
        "class_counts": class_counts,
        "files": {
            "argus_raw_v3.jsonl": {
                "sha256": _sha256_file(raw_path),
                "bytes": raw_path.stat().st_size,
            },
            "argus_condensed_v3.jsonl": {
                "sha256": _sha256_file(con_path),
                "bytes": con_path.stat().st_size,
            },
        },
        "notes": [
            "User text excludes category names, MITRE IDs, and scenario IDs.",
            "legacy_scenario_id is metadata-only for v2 traceability.",
            "No RAG variant in this release; retrieval is a later stage.",
            "Historical v2 JSONL and evaluation_results.json are unchanged.",
        ],
    }
    man_path = out_dir / "manifest.json"
    man_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(raw_records)} raw records to {raw_path}")
    print(f"Wrote {len(condensed_records)} condensed records to {con_path}")
    print(f"Wrote manifest to {man_path}")
    print(f"splits={split_counts}")


if __name__ == "__main__":
    main()
