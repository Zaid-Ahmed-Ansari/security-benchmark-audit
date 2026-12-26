"""JSON and Markdown audit reports."""

from __future__ import annotations

import json
from pathlib import Path

from publication.common import write_json


def escape(value) -> str:
    if value is None:
        return "—"
    if isinstance(value, float):
        return f"{value:.4f}"
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False)
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_value(value, level: int = 4) -> list[str]:
    lines = []
    if isinstance(value, dict):
        scalar = {k: v for k, v in value.items() if not isinstance(v, (dict, list))}
        nested = {k: v for k, v in value.items() if isinstance(v, (dict, list))}
        if scalar:
            lines += ["| Measurement | Value |", "| --- | --- |"]
            lines += [f"| {escape(k)} | {escape(v)} |" for k, v in scalar.items()]
            lines.append("")
        for key, child in nested.items():
            title = str(key).replace("_", " ")
            if level <= 6:
                lines += [f"{'#' * level} {title}", ""]
            else:
                lines += [f"**{title}**", ""]
            lines += render_value(child, level + 1)
    elif isinstance(value, list):
        if value and all(isinstance(x, dict) for x in value):
            columns = list(dict.fromkeys(k for x in value for k in x))
            lines += [
                "| " + " | ".join(escape(c) for c in columns) + " |",
                "| " + " | ".join("---" for _ in columns) + " |",
            ]
            for x in value:
                lines.append("| " + " | ".join(escape(x.get(c)) for c in columns) + " |")
        elif value:
            lines += [f"- {escape(x)}" for x in value]
        else:
            lines.append("None recorded.")
        lines.append("")
    else:
        lines += [escape(value), ""]
    return lines


def markdown(report: dict) -> str:
    d = report["dataset"]
    lines = [
        f"# Benchmark audit: {d['name']} ({d['representation']})", "",
        f"Records: {d['records']}. Labels: {', '.join(d['labels'])}.", "",
        "Results are separate measurements. This report does not combine them into an overall reliability score.", "",
    ]
    for name, checks in report["modules"].items():
        lines += [f"## {name.capitalize()}", ""]
        for check, value in checks.items():
            lines += [f"### {check.replace('_', ' ').capitalize()}", ""]
            if value.get("status") == "unavailable":
                lines += [f"Unavailable: {value['reason']}", ""]
            else:
                lines += render_value({k: v for k, v in value.items() if k != "status"})
    lines += ["## Limitations", ""]
    lines += [f"- {x}" for x in report["limitations"]]
    lines += ["", "## Provenance", ""]
    lines += render_value(report["provenance"], 3)
    return "\n".join(lines).rstrip() + "\n"


def write_report(report: dict, output: Path) -> tuple[Path, Path]:
    output = Path(output)
    paths = output / "report.json", output / "report.md"
    if any(p.exists() for p in paths):
        raise FileExistsError(f"Audit report already exists in {output}; choose a new output directory")
    output.mkdir(parents=True, exist_ok=True)
    write_json(paths[0], report)
    paths[1].write_text(markdown(report), encoding="utf-8")
    return paths
