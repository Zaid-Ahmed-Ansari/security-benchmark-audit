"""Command-line interface for the auditing framework."""

from __future__ import annotations

import argparse
import platform
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from argus_audit.adapters import DATASETS, load_dataset  # noqa: E402
from argus_audit.checks import (  # noqa: E402
    Sources, available, contamination, generalization, leakage, robustness,
)
from argus_audit.report import write_report  # noqa: E402
from publication.common import DOCS, ROOT, SEED, check_protocol, rel, sha256, utc  # noqa: E402

MODULES = ("leakage", "contamination", "generalization", "robustness")


def portable_path(value: str) -> str:
    path = Path(value)
    if not path.is_absolute():
        return value
    resolved = path.resolve()
    try:
        return str(resolved.relative_to(ROOT))
    except ValueError:
        return path.name


def portable_command(argv=None) -> list[str]:
    args = list(sys.argv[1:] if argv is None else argv)
    command = ["python", "-m", "argus_audit"]
    for arg in args:
        if arg.startswith("--") and "=" in arg:
            key, value = arg.split("=", 1)
            command.append(f"{key}={portable_path(value)}")
        else:
            command.append(portable_path(arg))
    return command


def run_audit(args, name: str, output: Path) -> dict:
    fields = {
        k: getattr(args, f"{k}_field")
        for k in ("id", "text", "label", "split", "group")
        if getattr(args, f"{k}_field") is not None
    }
    ds = load_dataset(name, args.input, args.representation, fields)
    sources = Sources()
    sources.track(ds.path)
    selected = args.modules or list(MODULES)
    modules = {}
    for module in selected:
        if module == "leakage":
            modules[module] = leakage(ds, sources)
        elif module == "contamination":
            modules[module] = contamination(ds, sources, skip_near=args.skip_near_duplicates)
        elif module == "generalization":
            result = generalization(ds, sources, args.predictions)
            if args.baseline_condition or args.comparison_condition:
                if not (args.baseline_condition and args.comparison_condition):
                    raise ValueError("Specify both --baseline-condition and --comparison-condition")
                conditions = result.get("supplied_predictions", {}).get("conditions", {})
                a = conditions.get(args.baseline_condition)
                b = conditions.get(args.comparison_condition)
                if a is None or b is None:
                    raise ValueError("Requested comparison conditions are absent from supplied predictions")
                result["performance_gaps"] = available(gaps={
                    "specified_comparison": {
                        "reference": args.baseline_condition,
                        "comparison": args.comparison_condition,
                        "accuracy_change": round(b["accuracy"] - a["accuracy"], 4),
                        "macro_f1_change": round(b["macro_f1"] - a["macro_f1"], 4),
                        "reference_n": a["n"], "comparison_n": b["n"],
                    }
                })
            modules[module] = result
        elif module == "robustness":
            modules[module] = robustness(ds, sources, args.robustness_pairs)

    limitations = [
        "Automated measurements identify indicators of benchmark weaknesses; they do not independently verify semantic correctness.",
        "Class-correlated features may represent legitimate security evidence.",
        "Saved model results apply only to the recorded models, inputs, and evaluation conditions.",
        "Benchmark results do not establish performance in production environments.",
    ]
    if name in ("v2", "v3", "v3x"):
        limitations.append("This dataset is synthetic.")
    if name == "v2":
        limitations.append("Historical v2 results are invalid as measures of classification capability because of label leakage.")
    if name == "secalertbench":
        limitations.append("SecAlertBench is a binary external dataset for local research use only.")

    protocol = {}
    if (DOCS / "PREREGISTRATION.freeze.json").exists():
        protocol["original"] = check_protocol()["sha256"]
    if (DOCS / "PREREGISTRATION_AMENDMENT_1.freeze.json").exists():
        from publication.counterfactuals import check_amendment
        protocol["amendment_1"] = check_amendment()["sha256"]

    code = sorted((SCRIPTS / "argus_audit").glob("*.py"))
    code += [
        SCRIPTS / "publication" / p
        for p in ("common.py", "template_audit.py", "stats.py", "robustness_stats.py")
    ]
    code.append(SCRIPTS / "validate_v3_leakage.py")
    report = {
        "schema_version": 1,
        "dataset": {
            "name": name,
            "representation": ds.representation,
            "records": len(ds.records),
            "labels": ds.labels,
            "label_counts": dict(sorted(Counter(r.label for r in ds.records).items())),
            "splits": dict(sorted(Counter(r.split or "cross-validation/unspecified" for r in ds.records).items())),
        },
        "modules": modules,
        "limitations": limitations,
        "provenance": {
            "created_utc": utc(),
            "command": portable_command(getattr(args, "_argv", None)),
            "python": platform.python_version(),
            "seed": SEED,
            "inputs": {portable_path(str(k)): v for k, v in sources.files.items()},
            "code": {rel(p): sha256(p) for p in code},
            "protocols": protocol,
        },
    }
    json_path, md_path = write_report(report, output)
    print(f"{name}: {json_path} ; {md_path}")
    return report


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="argus-audit",
        description="Audit leakage, contamination, generalization, and robustness in classification datasets.",
    )
    ap.add_argument("--dataset", choices=[*DATASETS, "all"], required=True)
    ap.add_argument("--input", type=Path, help="Input JSONL; required for generic data")
    ap.add_argument("--representation", choices=["raw", "condensed", "rag"], default="raw")
    ap.add_argument("--modules", nargs="+", choices=MODULES)
    ap.add_argument("--output", type=Path, help="New directory for report.json and report.md")
    ap.add_argument("--predictions", type=Path, help="JSONL predictions: id, pred, and optional condition")
    ap.add_argument("--robustness-pairs", type=Path, help="JSONL pairs: id, transformation, original_pred, pred")
    ap.add_argument("--baseline-condition")
    ap.add_argument("--comparison-condition")
    ap.add_argument("--skip-near-duplicates", action="store_true")
    for name in ("id", "text", "label", "split", "group"):
        ap.add_argument(f"--{name}-field", help=f"Generic JSONL field for {name}; supports dotted paths")
    return ap


def main(argv=None) -> int:
    ap = parser()
    args = ap.parse_args(argv)
    args._argv = argv
    if args.dataset == "generic" and args.input is None:
        ap.error("--dataset generic requires --input")
    if args.dataset == "all" and any((args.input, args.predictions, args.robustness_pairs)):
        ap.error("--dataset all uses default datasets and saved predictions")
    if args.dataset == "all" and args.representation == "rag":
        ap.error("RAG representation is available only for v2")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output = args.output or ROOT / "runs" / "audit" / stamp
    try:
        if args.dataset == "all":
            for name in ("v2", "v3", "v3x", "secalertbench"):
                run_audit(args, name, output / name)
        else:
            run_audit(args, args.dataset, output)
    except (ValueError, FileNotFoundError, FileExistsError, KeyError) as exc:
        print(f"Audit failed: {exc}", file=sys.stderr)
        return 2
    return 0
