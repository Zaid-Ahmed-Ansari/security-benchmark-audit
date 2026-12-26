# Security Benchmark Audit

![Auditing pipeline: dataset adapters, common records, four audit modules, and JSON and Markdown reports](docs/images/audit-pipeline.png)

- **Explicit leakage:** Finds labels exposed through class names, identifiers, metadata, and retrieved context.
- **Template contamination:** Measures duplicates, near duplicates, and shared templates between training and test data, and compares performance across template families.
- **Robustness drops:** Measures how often classifier predictions change when hostnames, IP addresses, timestamps, terminology, or formatting change.

**Paper:** *Evaluating Leakage, Shortcut Learning, and Robustness in AI-Based Security Incident Classification* is not yet publicly available. A link will be added here when it is published.

This Python command-line tool audits security incident classification benchmarks. It runs on a CPU and produces JSON and Markdown reports. It uses saved predictions for generalization and robustness checks and does not train models.

## Quick start

Requires Python 3.9 or later.

```bash
git clone https://github.com/Zaid-Ahmed-Ansari/security-benchmark-audit.git
cd security-benchmark-audit
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
export PYTHONPATH=scripts
```

Audit the historical dataset, which contains label leakage, and the cleaned dataset:

```bash
python -m argus_audit --dataset v2 --output output/v2
python -m argus_audit --dataset v3 --output output/v3
python -m argus_audit --dataset v3x --representation condensed --output output/v3x
```

Each output directory contains `report.json` and `report.md`. Use a new output directory for each run. Add `--skip-near-duplicates` for a faster audit, or select modules with `--modules leakage contamination`.

Sample reports: [v2 Markdown](reports/v2/report.md) · [v2 JSON](reports/v2/report.json) · [v3 Markdown](reports/v3/report.md) · [v3 JSON](reports/v3/report.json).

## Audit your own data

Create a JSON Lines file with one record per line:

```json
{"id":"example-1","text":"SSH login failed","label":"Attack","split":"train","group":"rule-1"}
```

`id`, `text`, and `label` are required. `split`, `group`, `metadata`, and `context` are optional. Use `--id-field`, `--text-field`, `--label-field`, `--split-field`, and `--group-field` to map other field names.

```bash
python -m argus_audit --dataset generic --input examples/data.jsonl \
  --predictions examples/predictions.jsonl \
  --baseline-condition random --comparison-condition grouped \
  --robustness-pairs examples/robustness_pairs.jsonl \
  --output output/custom
```

The [example files](examples/) are hand-written illustrations. Predictions use `{"id": "...", "pred": "...", "condition": "..."}`. Robustness pairs use `{"id": "...", "transformation": "...", "original_pred": "...", "pred": "...", "model": "..."}`. Checks without the required inputs are marked unavailable in the report.

## Generate synthetic data

```bash
python scripts/generate_v3_datasets.py --seed 42 --output-dir output/family-a
python scripts/generate_v3x_families.py --seed 42 --output-dir output/family-b
python scripts/publication/corrected_condensed.py
```

The corrected summary generator writes to `datasets/corrected_condensed/` and refuses to overwrite an existing dataset there.

| Dataset | Description |
| --- | --- |
| `datasets/v2/` | 1,000 historical incidents with label leakage, retained to demonstrate the audit |
| `datasets/v3/` | Family A: 1,000 incidents across ten classes |
| `datasets/v3x/` | Family B: 500 incidents across the same ten classes, generated from different templates |

Each dataset includes raw telemetry and condensed summaries. The v2 dataset also includes a retrieval-augmented version. The original condensed summaries used generator annotations; `scripts/publication/corrected_condensed.py` builds summaries from observable events.

## Results

All 1,000 raw v2 records contain their own class label. None of the 1,000 raw v3 records contain their own class label.

Logistic regression with TF-IDF features, using raw synthetic input:

| Training data | Test data | Accuracy |
| --- | --- | ---: |
| Family A | Family A | 100.0% |
| Family A | Family B | 16.0% |
| Family B | Family B | 100.0% |
| Family B | Family A | 19.0% |

On family B, logistic regression prediction consistency under label-preserving transformations ranged from 76.0% to 100.0% across the evaluated representations. On a balanced sample of 2,000 alerts from [SecAlertBench](https://github.com/Dxsssu/SecAlertBench), binary classification accuracy was 95.25% with random cross-validation and 90.80% when detection rules were held out.

## Optional SecAlertBench adapter

SecAlertBench is excluded because its pinned source repository does not specify a license. To audit it locally, download the pinned version and check its terms of use:

```bash
python scripts/publication/secalertbench_prepare.py
python -m argus_audit --dataset secalertbench --modules leakage contamination --output output/secalertbench
```

Downloaded data stays in `data/external/secalertbench/`, which Git ignores.

## Repository structure

```text
scripts/argus_audit/       Dataset adapters, audit checks, CLI, and reports
scripts/argus/             Synthetic incident generators and renderers
scripts/publication/       Duplicate detection, transformations, and statistics
datasets/                  Synthetic datasets and manifests
runs/publication/          Saved synthetic evaluation results
examples/                  Custom JSONL input example
reports/                   Sample audit reports
tests/                     Unit tests
docs/publication/          Original research protocols used by the generators
```

ARGUS is the internal name used in the code and dataset files.

## Tests

```bash
PYTHONPATH=scripts python -m unittest discover -s tests -v
```

## Limitations

The included datasets are synthetic, and the same author created both template families. These results do not establish performance on production security data. Automated checks identify indicators of benchmark weaknesses; class-correlated words can also be legitimate security evidence. The reports present separate measurements without combining them into a single score.

## License

Code is licensed under the [MIT License](LICENSE). Synthetic datasets, examples, and sample reports created for this project are licensed under [CC BY 4.0](LICENSE-DATA.md). Third-party material remains under its own terms.
