"""JSONL read/write helpers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

from argus.models import DatasetRecord, Incident
from argus.raw_format import build_raw_user_content
from argus.scenarios import generate_all_incidents


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for record in records:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def incidents_to_raw_records(incidents: list[Incident]) -> list[dict[str, Any]]:
    from argus.models import DatasetRecord

    return [
        DatasetRecord.from_incident(inc, build_raw_user_content(inc), variant="raw").to_dict()
        for inc in incidents
    ]


def load_or_generate_incidents(raw_path: Path, seed: int) -> list[Incident]:
    """Reconstruct incidents from raw JSONL metadata + user content is lossy; prefer in-memory pipeline."""
    return generate_all_incidents(seed)
