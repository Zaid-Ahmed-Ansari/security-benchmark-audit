"""Leakage, contamination, generalization, and robustness measurements."""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from argus_audit.adapters import Dataset, Record
from publication.common import (
    EXTERNAL, INVALID, ROOT, digest, latest_run, read_json, read_jsonl, rel, sha256,
)
from publication.stats import score
from publication.template_audit import duplicate_summary, near_duplicates
from validate_v3_leakage import normalize, rule_predict


def unavailable(reason: str) -> dict:
    return {"status": "unavailable", "reason": reason}


def available(**measurements) -> dict:
    return {"status": "measured", **measurements}


def fraction(n: int, d: int):
    return round(n / d, 4) if d else None


class Sources:
    def __init__(self):
        self.files = {}

    def track(self, path: Path) -> Path:
        path = Path(path)
        self.files[rel(path)] = sha256(path)
        return path

    def json(self, path: Path):
        return read_json(self.track(path))

    def jsonl(self, path: Path):
        return read_jsonl(self.track(path))


def partitions(ds: Dataset, sources: Sources) -> tuple[list[Record], list[Record], str]:
    if ds.name == "secalertbench" and ds.default_source:
        splits = sources.json(EXTERNAL / "split_manifest.json")
        if splits["ids"] != [r.id for r in ds.records]:
            raise ValueError("External split manifest does not match the dataset")
        fold = splits["folds"]["random"][0]
        return (
            [ds.records[i] for i in fold["train"]],
            [ds.records[i] for i in fold["test"]],
            "random fold 0; leakage probes use this fold as a reference",
        )
    return (
        [r for r in ds.records if r.split == "train"],
        [r for r in ds.records if r.split == "test"],
        "declared train and test splits",
    )


def contains(text: str, phrase: str) -> bool:
    if not phrase:
        return False
    return re.search(r"(?<!\w)" + re.escape(phrase) + r"(?!\w)", text, re.IGNORECASE) is not None


def probe_result(records: list[Record], predictions: list, labels: list[str]) -> dict:
    if not records:
        return unavailable("No evaluation records")
    covered = [(r, p) for r, p in zip(records, predictions) if p is not None]
    correct = sum(r.label == p for r, p in covered)
    return {
        "n": len(records),
        "covered": len(covered),
        "coverage": fraction(len(covered), len(records)),
        "correct": correct,
        "accuracy": fraction(correct, len(records)),
        "accuracy_when_covered": fraction(correct, len(covered)),
    }


def learned_probe(train: list[Record], test: list[Record], train_key, test_key=None) -> dict:
    test_key = test_key or train_key
    counts = defaultdict(Counter)
    for r in train:
        k = train_key(r)
        if k is not None:
            counts[k][r.label] += 1
    mapping = {
        k: sorted(c.items(), key=lambda x: (-x[1], x[0]))[0][0]
        for k, c in counts.items()
    }
    predictions = [mapping.get(test_key(r)) for r in test]
    return probe_result(test, predictions, [])


def identifier(value: str):
    m = re.fullmatch(r"(.*?)(\d+)", value)
    if not m:
        return None
    return f"{m.group(1)}band:{(max(int(m.group(2)), 1) - 1) // 100}"


def leakage(ds: Dataset, sources: Sources) -> dict:
    train, test, split_note = partitions(ds, sources)
    records = ds.records
    explicit = {}
    for r in records:
        found = [lab for lab in ds.labels if contains(r.text, lab)]
        explicit[r.id] = found

    out = {
        "ground_truth_label_exposure": available(
            n=len(records),
            records_containing_own_label=sum(r.label in explicit[r.id] for r in records),
            records_containing_any_label=sum(bool(explicit[r.id]) for r in records),
            rate=fraction(sum(r.label in explicit[r.id] for r in records), len(records)),
            test_probe=probe_result(
                test, [explicit[r.id][0] if len(explicit[r.id]) == 1 else None for r in test], ds.labels
            ),
            note="A label word can also be legitimate content; occurrence alone does not prove leakage.",
        )
    }

    if ds.name == "secalertbench":
        field_counts = Counter()
        for r in records:
            obj = json.loads(r.text.split("\n", 1)[1])
            for key, value in obj.items():
                if isinstance(value, str) and any(contains(value, lab) for lab in ds.labels):
                    field_counts[key] += 1
            if "Label" in obj:
                field_counts["Label"] += 1
        out["ground_truth_label_exposure"]["fields_containing_label_words"] = dict(sorted(field_counts.items()))
        detector = {}
        for key in ("attack_type", "rule_name"):
            def detector_value(r, key=key):
                value = json.loads(r.text.split("\n", 1)[1]).get(key)
                return None if value is None else str(value)
            if train and test:
                detector[key] = learned_probe(train, test, detector_value)
        out["detector_field_association"] = available(
            fields=detector,
            note="Detector-provided fields are part of the external model input. Each value is mapped to its majority label in the reference training fold.",
        ) if detector else unavailable("Training and test partitions are required")

    if train and test:
        def visible_identifier(r):
            if r.id and r.id in r.text:
                return identifier(r.id)
            if ds.name in ("v2", "v3", "v3x"):
                m = re.search(r"ARGUS-\d{4}", r.text)
                if m:
                    return identifier(m.group(0))
            return None

        out["class_correlated_identifiers"] = available(
            split=split_note,
            records_exposing_own_identifier=sum(bool(r.id and r.id in r.text) for r in records),
            stored_identifier_probe=learned_probe(train, test, lambda r: identifier(r.id)),
            model_input_identifier_probe=learned_probe(
                train, test, lambda r: identifier(r.id), visible_identifier
            ),
            note="Numeric identifiers are grouped into bands of 100; mappings are learned from training records.",
        )

        keys = sorted({k for r in records for k in r.metadata})
        metadata = {}
        for key in keys:
            if key in ("category", "label", "Label", "scenario_id"):
                continue

            def value(r, key=key):
                if key not in r.metadata:
                    return None
                return json.dumps(r.metadata[key], sort_keys=True, ensure_ascii=False)

            metadata[key] = {
                "distinct_values": len({value(r) for r in records if value(r) is not None}),
                **learned_probe(train, test, value),
            }
        out["metadata_association"] = available(
            fields=metadata,
            note="Metadata is assessed separately; association does not imply that the field is supplied to the model.",
        ) if metadata else unavailable("No additional metadata fields")
    else:
        out["class_correlated_identifiers"] = unavailable("Training and test partitions are required")
        out["metadata_association"] = unavailable("Training and test partitions are required")

    contexts = [r for r in records if r.context]
    if contexts:
        predictions = []
        knowledge = {}
        if ds.name in ("v2", "v3", "v3x"):
            from argus.rag_context import _KNOWLEDGE
            knowledge = _KNOWLEDGE
        for r in contexts:
            matches = [
                lab for lab in ds.labels
                if contains(r.context, lab)
                or (lab in knowledge and knowledge[lab]["definition"] in r.context)
            ]
            predictions.append(matches[0] if len(matches) == 1 else None)
        out["label_dependent_context"] = available(
            records_with_context=len(contexts),
            probe=probe_result(contexts, predictions, ds.labels),
        )
    else:
        out["label_dependent_context"] = available(
            records_with_context=0,
            note="No retrieved-context blocks or context fields were found.",
        )

    if ds.name in ("v2", "v3", "v3x"):
        target = test or records
        out["known_giveaway_phrases"] = available(
            probe=probe_result(target, [rule_predict(r.text) for r in target], ds.labels)
        )
    else:
        out["known_giveaway_phrases"] = unavailable("The fixed phrase rules apply to the synthetic ten-class datasets")

    if train:
        docs = defaultdict(Counter)
        for r in train:
            tokens = set(re.findall(r"[A-Za-z][A-Za-z_]{2,}", r.text.lower()))
            for token in tokens:
                docs[token][r.label] += 1
        features = []
        for token, counts in docs.items():
            support = sum(counts.values())
            if support < 5:
                continue
            label, count = sorted(counts.items(), key=lambda x: (-x[1], x[0]))[0]
            features.append({
                "feature": token, "label": label, "training_documents": support,
                "purity": round(count / support, 4),
            })
        features.sort(key=lambda x: (-x["purity"], -x["training_documents"], x["feature"]))
        if ds.restricted:
            out["class_correlated_text"] = available(
                features_considered=len(features),
                features_with_purity_at_least_0_95=sum(f["purity"] >= 0.95 for f in features),
                note="Feature strings are omitted to keep restricted external content local. Purity 0.95 is a descriptive reporting cutoff.",
            )
        else:
            out["class_correlated_text"] = available(
                features_considered=len(features),
                leading_features=features[:20],
                note="Word features occurring in at least five training documents, ranked by class purity. Predictive words may be legitimate evidence.",
            )
    else:
        out["class_correlated_text"] = unavailable("Training records are required")
    return out


def overlap(train: list[Record], test: list[Record], near_pairs: set | None = None) -> dict:
    train_ids = {r.id for r in train}
    literal = {digest(r.text) for r in train}
    normalized = {digest(normalize(r.text)) for r in train}
    train_groups = {r.group for r in train if r.group is not None}
    test_groups = {r.group for r in test if r.group is not None}
    out = {
        "train_n": len(train),
        "test_n": len(test),
        "shared_ids": sum(r.id in train_ids for r in test),
        "literal_duplicate_test_records": sum(digest(r.text) in literal for r in test),
        "normalized_duplicate_test_records": sum(digest(normalize(r.text)) in normalized for r in test),
        "shared_groups": len(train_groups & test_groups) if train_groups or test_groups else None,
        "test_records_in_shared_groups": (
            sum(r.group in train_groups for r in test if r.group is not None)
            if train_groups or test_groups else None
        ),
    }
    if near_pairs is not None:
        adjacent = set()
        test_ids = {r.id for r in test}
        for a, b in near_pairs:
            if a in train_ids and b in test_ids:
                adjacent.add(b)
            if b in train_ids and a in test_ids:
                adjacent.add(a)
        out["near_duplicate_test_records"] = len(adjacent)
    return out


def contamination(ds: Dataset, sources: Sources, skip_near: bool = False) -> dict:
    records = ds.records
    texts = [r.text for r in records]
    out = {"duplicates": available(**duplicate_summary(texts))}
    pairs = None
    if skip_near:
        out["near_duplicates"] = unavailable("Near-duplicate computation was skipped by request")
    else:
        nd = near_duplicates(texts)
        pairs = {(records[a].id, records[b].id) for a, b, _ in nd["pairs"]}
        groups = Counter(nd["groups"])
        conflicting = sum(records[a].label != records[b].label for a, b, _ in nd["pairs"])
        out["near_duplicates"] = available(
            pairs=len(pairs), groups=len(groups), largest_group=max(groups.values()),
            pairs_with_different_labels=conflicting, threshold=0.8,
        )

    if ds.name == "secalertbench" and ds.default_source:
        splits = sources.json(EXTERNAL / "split_manifest.json")
        conditions = {}
        for split, folds in splits["folds"].items():
            fold_results = []
            for f, fold in enumerate(folds):
                train = [records[i] for i in fold["train"]]
                test = [records[i] for i in fold["test"]]
                fold_results.append({"fold": f, **overlap(train, test, pairs)})
            conditions[split] = {
                "folds": fold_results,
                "totals": {
                    k: sum(x[k] for x in fold_results)
                    for k in fold_results[0]
                    if k != "fold" and all(isinstance(x[k], int) for x in fold_results)
                },
            }
        out["train_test_overlap"] = available(conditions=conditions)
    else:
        train, test, note = partitions(ds, sources)
        if train and test:
            out["train_test_overlap"] = available(split=note, **overlap(train, test, pairs))
        else:
            out["train_test_overlap"] = unavailable("Training and test partitions are required")

    known = [r for r in records if r.group is not None]
    if known:
        out["template_families"] = available(
            records_with_group=len(known),
            records_without_group=len(records) - len(known),
            groups=len({r.group for r in known}),
            note="Groups are template families for synthetic data and detection rules for SecAlertBench.",
        )
    else:
        out["template_families"] = unavailable("No template-family or grouping information")
    return out


def brief(rows: list[dict], labels: list[str]) -> dict:
    s = score(rows, labels)
    return {k: s[k] for k in ("n", "accuracy", "macro_f1", "invalid")}


def group_predictions(rows: list[dict]) -> dict[str, list[dict]]:
    out = defaultdict(list)
    for r in rows:
        out[str(r.get("experiment", r.get("condition", "default")))].append(r)
    return dict(out)


def generalization(ds: Dataset, sources: Sources, predictions: Path | None = None) -> dict:
    out = {}
    if predictions is not None:
        rows = sources.jsonl(predictions)
        records = {r.id: r for r in ds.records}
        grouped = group_predictions(rows)
        conditions = {}
        for name, rr in grouped.items():
            normalized = []
            seen = set()
            for r in rr:
                i = str(r["id"])
                if i not in records:
                    raise ValueError(f"Prediction refers to unknown record: {i}")
                if i in seen:
                    raise ValueError(f"Duplicate prediction: {name}/{i}")
                seen.add(i)
                if "true" in r and str(r["true"]) != records[i].label:
                    raise ValueError(f"Prediction label differs from dataset: {i}")
                normalized.append({"id": i, "true": records[i].label, "pred": r.get("pred", INVALID)})
            conditions[name] = brief(normalized, ds.labels)
        out["supplied_predictions"] = available(conditions=conditions, source=rel(predictions))
        out["performance_gaps"] = unavailable(
            "Supply --baseline-condition and --comparison-condition to calculate a specified gap"
        ) if len(conditions) else unavailable("No prediction conditions")
        return out

    if not ds.default_source or ds.name not in ("v3", "v3x", "secalertbench"):
        return {
            "evaluation": unavailable("No saved evaluation for this dataset; supply --predictions"),
            "performance_gaps": unavailable("No saved evaluation conditions"),
        }

    if ds.name in ("v3", "v3x"):
        run = latest_run("exp_c", "classical")
        if run is None:
            return {"evaluation": unavailable("Experiment C has not been completed")}
        summary = sources.json(run / "summary.json")["results"]
        conditions = {}
        for name, r in summary.items():
            v, direction, ablation, model = name.split("|")
            if v != ds.representation or ablation != "none":
                continue
            if not direction.endswith("_" + ("A" if ds.name == "v3" else "B")):
                continue
            conditions[f"{direction}|{model}"] = {
                "n": r["n"], "accuracy": r["accuracy"], "macro_f1": r["macro_f1"],
                "train_n": r["train_n"],
                "condition": (
                    "held-out template family" if direction in ("A_to_B", "B_to_A")
                    else "mixed-family training" if direction.startswith("mixed")
                    else "in-family random split"
                ),
            }
        gaps = {}
        for model in ("logreg", "linearsvm"):
            if ds.name == "v3":
                comparisons = [("A_to_A", "B_to_A"), ("mixed_to_A", "B_to_A")]
            else:
                comparisons = [("B_to_B", "A_to_B"), ("mixed_to_B", "A_to_B")]
            for a, b in comparisons:
                x, y = conditions.get(f"{a}|{model}"), conditions.get(f"{b}|{model}")
                if x and y:
                    gaps[f"{a}_to_{b}|{model}"] = {
                        "reference": a, "comparison": b,
                        "accuracy_change": round(y["accuracy"] - x["accuracy"], 4),
                        "macro_f1_change": round(y["macro_f1"] - x["macro_f1"], 4),
                        "reference_n": x["n"], "comparison_n": y["n"],
                    }
        out["evaluation"] = available(source=rel(run), conditions=conditions)
        out["performance_gaps"] = available(
            gaps=gaps,
            note="Saved Experiment C conditions. Family-B held-out evaluation uses all family-B records; other family-B conditions use its test split.",
        )
        return out

    run = latest_run("exp_d", "classical")
    if run is None:
        return {"evaluation": unavailable("Experiment D has not been completed")}
    summary = sources.json(run / "summary.json")["results"]
    conditions = {
        name: {
            "n": r["n"], "accuracy": r["accuracy"], "macro_f1": r["macro_f1"],
            "split": r["split"], "ablation": r["ablation"], "model": r["model"],
        }
        for name, r in summary.items()
    }
    gaps = {}
    for model in ("logreg", "linearsvm"):
        for a, b in (("random", "grouped"), ("random", "strict"), ("grouped", "strict")):
            x, y = summary[f"{a}|none|{model}"], summary[f"{b}|none|{model}"]
            gaps[f"{a}_to_{b}|{model}"] = {
                "accuracy_change": round(y["accuracy"] - x["accuracy"], 4),
                "macro_f1_change": round(y["macro_f1"] - x["macro_f1"], 4),
            }
    return {
        "evaluation": available(source=rel(run), conditions=conditions),
        "performance_gaps": available(gaps=gaps),
    }


def compact_robustness(r: dict) -> dict:
    keys = (
        "n", "changed", "unchanged", "not_applicable", "validation_failures",
        "original_accuracy", "transformed_accuracy", "accuracy_change",
        "original_macro_f1", "transformed_macro_f1", "macro_f1_change",
        "consistency", "correct_to_incorrect_rate", "incorrect_to_correct_rate",
        "transformed_invalid_rate", "ci95",
    )
    return {k: r[k] for k in keys if k in r}


def stability(rows: list[dict], preserving: tuple) -> dict:
    groups = defaultdict(list)
    for r in rows:
        if r.get("status") == "not_applicable" or r.get("transformation") not in preserving:
            continue
        key = "|".join(str(r.get(k, "")) for k in ("split", "model") if r.get(k) is not None)
        groups[key, r["id"]].append(r)
    totals = defaultdict(Counter)
    for (key, _), rr in groups.items():
        totals[key]["records"] += 1
        totals[key]["stable_across_all"] += int(all(r["consistent"] for r in rr))
        totals[key]["pairs"] += len(rr)
        totals[key]["consistent_pairs"] += sum(bool(r["consistent"]) for r in rr)
    return {
        key: {
            **dict(c),
            "stable_fraction": fraction(c["stable_across_all"], c["records"]),
        }
        for key, c in sorted(totals.items())
    }


def robustness(ds: Dataset, sources: Sources, pairs_path: Path | None = None) -> dict:
    from publication.counterfactuals import EXTERNAL_TRANSFORMS, PRESERVING
    from publication.robustness_stats import summarize_pairs

    if pairs_path is not None:
        records = {r.id: r for r in ds.records}
        grouped = defaultdict(list)
        all_rows = []
        for p in sources.jsonl(pairs_path):
            i = str(p["id"])
            if i not in records:
                raise ValueError(f"Robustness pair refers to unknown record: {i}")
            a, b = p.get("original_pred"), p.get("pred")
            a = a if a in ds.labels else INVALID
            b = b if b in ds.labels else INVALID
            truth = records[i].label
            row = {
                "id": i, "true": truth, "original_pred": a, "pred": b,
                "original_correct": a == truth, "correct": b == truth,
                "consistent": a == b and a != INVALID,
                "status": p.get("status", "changed"),
                "validation_passed": bool(p.get("validation_passed", True)),
                "cluster": records[i].group or i,
                "char_change": p.get("char_change", 0),
                "transformation": str(p["transformation"]),
                "model": str(p.get("model", "default")),
            }
            grouped[f"{row['model']}|{row['transformation']}"].append(row)
            all_rows.append(row)
        return {
            "counterfactuals": available(
                source=rel(pairs_path),
                conditions={k: compact_robustness(summarize_pairs(v, ds.labels, infer=False))
                            for k, v in sorted(grouped.items())},
            ),
            "stability": available(conditions=stability(
                all_rows, tuple(sorted({r["transformation"] for r in all_rows}))
            )),
            "feature_sensitivity": unavailable("No feature-ablation results supplied"),
        }

    if not ds.default_source or ds.name not in ("v3", "v3x", "secalertbench"):
        return {
            "counterfactuals": unavailable("No saved robustness results; supply --robustness-pairs"),
            "stability": unavailable("No saved robustness predictions"),
            "feature_sensitivity": unavailable("No saved feature-ablation results"),
        }

    external = ds.name == "secalertbench"
    run = latest_run("exp_e", "external" if external else "synthetic")
    out = {}
    if run is None:
        out["counterfactuals"] = unavailable("Experiment E has not been completed")
        out["stability"] = unavailable("Experiment E has not been completed")
    else:
        summary = sources.json(run / "summary.json")
        family = "A" if ds.name == "v3" else "B"
        selected = {}
        for key, value in summary["results"].items():
            parts = key.split("|")
            if external or (parts[1] == ds.representation and parts[2] == family):
                selected[key] = compact_robustness(value)
        out["counterfactuals"] = available(source=rel(run), conditions=selected)
        pred_path = ROOT / summary["private_predictions"]["path"] if external else run / "predictions.jsonl"
        if pred_path.exists():
            rows = sources.jsonl(pred_path)
            if not external:
                rows = [r for r in rows if r["family"] == family and r["representation"] == ds.representation]
            out["stability"] = available(
                conditions=stability(rows, EXTERNAL_TRANSFORMS if external else PRESERVING)
            )
        else:
            out["stability"] = unavailable("Record-level robustness predictions are not available locally")
        if not external:
            out["evidence_removal"] = available(
                source=rel(run),
                conditions={
                    k: {x: v[x] for x in (
                        "n", "persistence_rate", "any_attack_predicted",
                        "benign_or_non_attack_predicted", "confidence",
                    )}
                    for k, v in summary["evidence_removal"].items()
                    if k.split("|")[1] == ds.representation and k.split("|")[2] == family
                },
            )

    base = latest_run("exp_d" if external else "exp_c", "classical")
    if base is None:
        out["feature_sensitivity"] = unavailable("No saved ablation experiment")
    else:
        summary = sources.json(base / "summary.json")["results"]
        changes = {}
        for key, r in summary.items():
            parts = key.split("|")
            if external:
                split, ablation, model = parts
                reference = f"{split}|none|{model}"
            else:
                v, direction, ablation, model = parts
                if v != ds.representation or not direction.endswith("_" + ("A" if ds.name == "v3" else "B")):
                    continue
                reference = f"{v}|{direction}|none|{model}"
            if ablation == "none":
                continue
            ref = summary[reference]
            changes[key] = {
                "reference_accuracy": ref["accuracy"],
                "ablated_accuracy": r["accuracy"],
                "accuracy_change": round(r["accuracy"] - ref["accuracy"], 4),
                "macro_f1_change": round(r["macro_f1"] - ref["macro_f1"], 4),
            }
        out["feature_sensitivity"] = available(
            source=rel(base), conditions=changes,
            note="Existing ablation experiments; synthetic ablations refit models on masked training and test inputs.",
        )
        if not external and (base / "features.json").exists():
            features = sources.json(base / "features.json")
            out["feature_sensitivity"]["leading_features"] = {
                k: {label: values[:5] for label, values in v.items()}
                for k, v in features.items()
                if k.startswith(ds.representation + "|") and "|none|" in k
            }

    qwen = latest_run("exp_e", "qwen_import")
    if qwen is None:
        out["qwen_robustness"] = unavailable("Pinned Qwen robustness results have not been imported")
    else:
        summary = sources.json(qwen / "summary.json")
        selected = {}
        for key, value in summary["results"].items():
            parts = key.split("|")
            if external and parts[0] == "external":
                selected[key] = compact_robustness(value)
            elif not external and parts[0] == "synthetic" and ds.representation == "raw" and parts[2] == ("A" if ds.name == "v3" else "B"):
                selected[key] = compact_robustness(value)
        out["qwen_robustness"] = (
            available(source=rel(qwen), conditions=selected) if selected
            else unavailable("Qwen robustness evaluation used raw synthetic input and external alerts")
        )
    return out
