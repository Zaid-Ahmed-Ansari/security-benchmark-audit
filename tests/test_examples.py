import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from argus_audit.cli import main
from publication.common import read_json


class ExampleTests(unittest.TestCase):
    def test_custom_example_runs_all_modules(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "audit"
            result = main([
                "--dataset", "generic",
                "--input", str(ROOT / "examples/data.jsonl"),
                "--predictions", str(ROOT / "examples/predictions.jsonl"),
                "--baseline-condition", "random",
                "--comparison-condition", "grouped",
                "--robustness-pairs", str(ROOT / "examples/robustness_pairs.jsonl"),
                "--output", str(out),
            ])
            self.assertEqual(result, 0)
            modules = read_json(out / "report.json")["modules"]
            self.assertEqual(
                modules["leakage"]["ground_truth_label_exposure"]["records_containing_own_label"], 1
            )
            self.assertEqual(
                modules["contamination"]["train_test_overlap"]["literal_duplicate_test_records"], 1
            )
            gap = modules["generalization"]["performance_gaps"]["gaps"]["specified_comparison"]
            self.assertEqual(gap["accuracy_change"], -0.5)
            condition = modules["robustness"]["counterfactuals"]["conditions"]["example|hostname"]
            self.assertEqual(condition["consistency"], 0.75)

    def test_builtin_synthetic_audits(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("v3", "v3x"):
                with self.subTest(dataset=name):
                    out = Path(tmp) / name
                    self.assertEqual(main([
                        "--dataset", name, "--skip-near-duplicates", "--output", str(out)
                    ]), 0)
                    modules = read_json(out / "report.json")["modules"]
                    self.assertEqual(modules["generalization"]["evaluation"]["status"], "measured")
                    self.assertEqual(modules["robustness"]["counterfactuals"]["status"], "measured")


if __name__ == "__main__":
    unittest.main()
