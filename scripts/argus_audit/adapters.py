"""Adapters from supported datasets to a common audit record."""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCRIPTS = Path(__file__).resolve().parents[1]
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from publication.common import (  # noqa: E402
    BINARY, EXTERNAL, LABELS, ROOT, digest, family_id, read_json, read_jsonl, sha256,
)

DATASETS = ("v2", "v3", "v3x", "secalertbench", "generic")


@dataclass
class Record:
    id: str
    text: str
    label: str
    split: str | None = None
    group: str | None = None
    metadata: dict = field(default_factory=dict)
    context: str | None = None


@dataclass
class Dataset:
    name: str
    records: list[Record]
    labels: list[str]
    path: Path
    representation: str
    default_source: bool = True
    restricted: bool = False


def default_path(name: str, representation: str = "raw") -> Path:
    if name == "secalertbench":
        return EXTERNAL / "sample.jsonl"
    if name in ("v2", "v3", "v3x"):
        allowed = ("raw", "condensed", "rag") if name == "v2" else ("raw", "condensed")
        if representation not in allowed:
            raise ValueError(f"{name} supports representations: {', '.join(allowed)}")
        return ROOT / "datasets" / name / f"argus_{representation}_{name}.jsonl"
    raise ValueError("Generic datasets require --input")


def get_field(row: dict, name: str, default: Any = None) -> Any:
    if name in row:
        return row[name]
    value: Any = row
    for part in name.split("."):
        if not isinstance(value, dict) or part not in value:
            return default
        value = value[part]
    return value


def load_dataset(name: str, path: Path | None = None, representation: str = "raw",
                 fields: dict[str, str] | None = None) -> Dataset:
    if name not in DATASETS:
        raise ValueError(f"Unknown dataset adapter: {name}")
    builtin = default_path(name, representation) if name != "generic" else None
    path = Path(path) if path is not None else builtin
    if path is None:
        raise ValueError("Generic datasets require --input")
    is_default = builtin is not None and path.resolve() == builtin.resolve()
    if is_default and name in ("v3", "v3x"):
        manifest = read_json(path.parent / "manifest.json")
        if sha256(path) != manifest["files"][path.name]["sha256"]:
            raise ValueError(f"Checksum mismatch: {path}")
    if is_default and name == "secalertbench":
        manifest = read_json(EXTERNAL / "manifest.json")
        if sha256(path) != manifest["prepared_files"][path.name]:
            raise ValueError(f"Checksum mismatch: {path}")

    records = []
    mapping = {"id": "id", "text": "text", "label": "label", "split": "split", "group": "group"}
    mapping.update(fields or {})
    for number, row in enumerate(read_jsonl(path), 1):
        try:
            if name in ("v2", "v3", "v3x"):
                m = dict(row["metadata"])
                text = next(x["content"] for x in row["messages"] if x["role"] == "user")
                label = m["category"]
                group = m.get("template_family")
                if group is None and name == "v3":
                    group = family_id("A", label)
                context = None
                if "=== RETRIEVED CONTEXT ===" in text:
                    context = text.split("=== RETRIEVED CONTEXT ===", 1)[1]
                r = Record(str(m["scenario_id"]), text, str(label), m.get("split"), group, m, context)
            elif name == "secalertbench":
                from publication.secalertbench_prepare import serialize
                r = Record(
                    str(row["id"]), serialize(row["record"]), str(row["label"]),
                    split=None, group="R-" + digest(str(row["rule_name"]))[:16],
                    metadata={"strict_group": row.get("strict_group")},
                )
            else:
                required = [get_field(row, mapping[k]) for k in ("id", "text", "label")]
                if any(x is None for x in required):
                    raise ValueError("missing id, text, or label")
                i, text, label = required
                if not isinstance(text, str):
                    raise ValueError("text must be a string")
                split = get_field(row, mapping["split"])
                group = get_field(row, mapping["group"])
                metadata = row.get("metadata") or {}
                if not isinstance(metadata, dict):
                    raise ValueError("metadata must be an object")
                context = row.get("context")
                if context is not None and not isinstance(context, str):
                    context = json.dumps(context, ensure_ascii=False)
                r = Record(str(i), text, str(label), None if split is None else str(split),
                           None if group is None else str(group), dict(metadata), context)
            if not isinstance(r.text, str):
                raise ValueError("text must be a string")
            records.append(r)
        except (KeyError, StopIteration, TypeError, ValueError) as exc:
            raise ValueError(f"{path}: invalid record on line {number}: {exc or type(exc).__name__}") from exc

    if not records:
        raise ValueError(f"{path}: dataset is empty")
    ids = [r.id for r in records]
    if len(set(ids)) != len(ids):
        raise ValueError(f"{path}: duplicate record IDs")
    if name in ("v2", "v3", "v3x"):
        labels = list(LABELS)
    elif name == "secalertbench":
        labels = list(BINARY)
    else:
        labels = sorted({r.label for r in records})
    unknown = {r.label for r in records} - set(labels)
    if unknown:
        raise ValueError(f"{path}: unknown labels: {sorted(unknown)}")
    return Dataset(
        name=name, records=records, labels=labels, path=path,
        representation="binary" if name == "secalertbench" else representation,
        default_source=is_default, restricted=name == "secalertbench",
    )
