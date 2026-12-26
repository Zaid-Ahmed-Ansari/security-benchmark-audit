"""Focused tests for audit adapters, controlled transformations, and reports."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from argus_audit.adapters import load_dataset  # noqa: E402
from argus_audit.checks import Sources, contamination, leakage  # noqa: E402
from argus_audit.cli import main  # noqa: E402
from argus_audit.report import write_report  # noqa: E402
from publication.common import EXTERNAL, load_family, read_json, user_text, write_jsonl  # noqa: E402
from publication.counterfactuals import (  # noqa: E402
    PRESERVING, REMOVAL, check_amendment, external_transform, incidents,
    ip_category, transform, validate,
)
from publication.robustness_stats import comparison_family, summarize_pairs  # noqa: E402



class AuditTests(unittest.TestCase):
    def test_synthetic_adapters(self):
        for name in ("v2", "v3", "v3x"):
            with self.subTest(name=name):
                ds = load_dataset(name)
                self.assertTrue(ds.records)
                self.assertEqual(len(ds.labels), 10)
                self.assertEqual(len({r.id for r in ds.records}), len(ds.records))

    def test_external_adapter(self):
        if not (EXTERNAL / "sample.jsonl").exists():
            self.skipTest("SecAlertBench is available only locally")
        ds = load_dataset("secalertbench")
        self.assertEqual(len(ds.records), 2000)
        self.assertTrue(ds.restricted)
        self.assertTrue(all('"Label"' not in r.text for r in ds.records[:10]))

    def test_generic_adapter_and_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            path = tmp_path / "data.jsonl"
            rows = [
                {"key": "item-1", "content": "Brute Force failed login", "answer": "Brute Force", "part": "train", "family": "x"},
                {"key": "item-2", "content": "Brute Force failed login", "answer": "Brute Force", "part": "test", "family": "x"},
                {"key": "item-101", "content": "routine health check", "answer": "Benign Activity", "part": "train", "family": "y"},
                {"key": "item-102", "content": "routine service check", "answer": "Benign Activity", "part": "test", "family": "y"},
            ]
            write_jsonl(path, rows)
            fields = {"id": "key", "text": "content", "label": "answer", "split": "part", "group": "family"}
            ds = load_dataset("generic", path, fields=fields)
            sources = Sources()
            self.assertEqual(leakage(ds, sources)["ground_truth_label_exposure"]["records_containing_own_label"], 2)
            c = contamination(ds, sources)
            self.assertEqual(c["train_test_overlap"]["literal_duplicate_test_records"], 1)
            self.assertEqual(c["train_test_overlap"]["shared_groups"], 2)

            out = tmp_path / "audit"
            args = [
                "--dataset", "generic", "--input", str(path), "--output", str(out),
                "--id-field", "key", "--text-field", "content", "--label-field", "answer",
                "--split-field", "part", "--group-field", "family",
            ]
            self.assertEqual(main(args), 0)
            report = read_json(out / "report.json")
            self.assertEqual(report["modules"]["robustness"]["counterfactuals"]["status"], "unavailable")
            self.assertTrue(report["provenance"]["inputs"])
            md = (out / "report.md").read_text()
            self.assertIn("## Limitations", md)
            self.assertIn("Unavailable:", md)
            with self.assertRaises(FileExistsError):
                write_report(report, out)

            write_jsonl(path, [rows[0], rows[0]])
            with self.assertRaisesRegex(ValueError, "duplicate"):
                load_dataset("generic", path, fields=fields)

    def test_synthetic_transformations(self):
        check_amendment()
        inc = incidents()
        for variant in ("raw", "condensed"):
            for family in ("A", "B"):
                record = next(
                    r for r in load_family(family, variant)
                    if r["metadata"]["split"] == "validation" and r["metadata"]["category"] == "Brute Force"
                )
                metadata = record["metadata"]
                incident = inc[metadata["scenario_id"]]
                original = user_text(record)
                for kind in (*PRESERVING, *REMOVAL):
                    with self.subTest(variant=variant, family=family, kind=kind):
                        result = transform(original, variant, incident, kind)
                        checked = validate(original, result, variant, incident, kind, metadata)
                        self.assertTrue(checked["valid"], checked)
                        self.assertEqual(result, transform(original, variant, incident, kind))
                        if variant == "condensed" and kind == "timestamp":
                            self.assertEqual(result["status"], "not_applicable")
                        if kind == "ip":
                            for a, b in result["details"]["mapping"].items():
                                self.assertEqual(ip_category(a), ip_category(b))
                corrupted = transform(original, variant, incident, "hostname")
                corrupted = {**corrupted, "text": corrupted["text"] + "\nBrute Force"}
                self.assertFalse(validate(original, corrupted, variant, incident, "hostname", metadata)["valid"])

    def test_external_transformations(self):
        record = {
            "sip": "10.0.0.1", "dip": "8.8.8.8",
            "uri": "/check?from=10.0.0.1&to=8.8.8.8:443",
            "dport": 443, "host": None,
        }
        compact = external_transform(record, "test", "compact_json")
        mapped = external_transform(record, "test", "ip")
        self.assertTrue(compact["validation"]["valid"])
        self.assertTrue(mapped["validation"]["valid"])
        a = json.loads(compact["text"].split("\n", 1)[1])
        b = json.loads(mapped["text"].split("\n", 1)[1])
        self.assertEqual(a["sip"], "10.0.0.1")
        self.assertNotEqual(b["sip"], a["sip"])
        self.assertIn(b["sip"], b["uri"])
        self.assertIn(b["dip"] + ":443", b["uri"])
        self.assertEqual(b["dport"], 443)
        self.assertIsNone(b["host"])

    def test_transition_metrics_and_comparison_family(self):
        rows = []
        for i, (a, b) in enumerate([
            ("Attack", "Attack"),
            ("Attack", "Non-Attack"),
            ("Non-Attack", "Attack"),
        ]):
            rows.append({
                "id": str(i), "true": "Attack", "original_pred": a, "pred": b,
                "original_correct": a == "Attack", "correct": b == "Attack",
                "consistent": a == b, "status": "changed", "validation_passed": True,
                "cluster": str(i), "char_change": 0,
            })
        s = summarize_pairs(rows, ["Attack", "Non-Attack"], infer=False)
        self.assertEqual(s["correct_to_incorrect"], 1)
        self.assertEqual(s["incorrect_to_correct"], 1)
        self.assertEqual(s["consistency"], round(1 / 3, 4))
        self.assertEqual(len(comparison_family()), 88)


if __name__ == "__main__":
    unittest.main()
