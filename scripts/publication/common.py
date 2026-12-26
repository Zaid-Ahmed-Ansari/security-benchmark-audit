"""Shared I/O and provenance for the publication experiments."""

from __future__ import annotations

import hashlib
import json
import shlex
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPTS = Path(__file__).resolve().parents[1]
ROOT = SCRIPTS.parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from argus.constants import CATEGORIES  # noqa: E402

SEED = 42
LABELS = [c[0] for c in CATEGORIES]
BINARY = ["Attack", "Non-Attack"]
INVALID = "__UNPARSED__"
VARIANTS = ("raw", "condensed")
PUB = ROOT / "runs" / "publication"
EXTERNAL = ROOT / "data" / "external" / "secalertbench"
DOCS = ROOT / "docs" / "publication"
HIST_ML = ROOT / "runs" / "ml-baselines" / "20261103T074252Z"
HIST_QWEN = ROOT / "runs" / "qwen-base" / "20261103T091000Z"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path: Path, obj: Any) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def read_jsonl(path: Path) -> list[dict]:
    with Path(path).open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def rel(path: Path) -> str:
    path = Path(path).resolve()
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def check_protocol() -> dict:
    freeze = read_json(DOCS / "PREREGISTRATION.freeze.json")
    if sha256(DOCS / "PREREGISTRATION.md") != freeze["sha256"]:
        raise SystemExit("PREREGISTRATION.md differs from its frozen checksum")
    return freeze


def user_text(r: dict) -> str:
    return next(m["content"] for m in r["messages"] if m["role"] == "user")


def family_id(family: str, category: str) -> str:
    return family + ":" + category.lower().replace(" ", "_")


def dataset_path(family: str, variant: str) -> Path:
    version = "v3" if family == "A" else "v3x"
    return ROOT / "datasets" / version / f"argus_{variant}_{version}.jsonl"


def load_family(family: str, variant: str) -> list[dict]:
    path = dataset_path(family, variant)
    manifest = read_json(path.parent / "manifest.json")
    if sha256(path) != manifest["files"][path.name]["sha256"]:
        raise SystemExit(f"Checksum mismatch: {path}")
    return read_jsonl(path)


def new_run(experiment: str) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = PUB / experiment / stamp
    n = 1
    while path.exists():
        path = PUB / experiment / f"{stamp}_{n}"
        n += 1
    path.mkdir(parents=True)
    return path


def start_meta(run: Path, inputs: list[Path], extra: dict | None = None) -> dict:
    from publication.env_capture import capture

    freeze = check_protocol()
    meta = {
        "run_id": run.name,
        "started_utc": utc(),
        "status": "running",
        "seed": SEED,
        "command": " ".join(shlex.quote(a) for a in [sys.executable, *sys.argv]),
        "protocol_sha256": freeze["sha256"],
        "inputs": {rel(p): sha256(p) for p in inputs},
        "scripts": {
            rel(p): sha256(p)
            for p in sorted((SCRIPTS / "publication").glob("*.py"))
        },
        "environment": capture(),
    }
    if extra:
        meta.update(extra)
    write_json(run / "run_meta.json", meta)
    return meta


def finish(run: Path, meta: dict) -> None:
    meta["status"] = "complete"
    meta["finished_utc"] = utc()
    write_json(run / "run_meta.json", meta)


def latest_run(experiment: str, kind: str | None = None) -> Path | None:
    base = PUB / experiment
    if not base.exists():
        return None
    found = []
    for p in sorted(base.iterdir()):
        m = p / "run_meta.json"
        if m.exists():
            meta = read_json(m)
            if meta.get("status") == "complete" and (kind is None or meta.get("kind") == kind):
                found.append(p)
    return found[-1] if found else None
