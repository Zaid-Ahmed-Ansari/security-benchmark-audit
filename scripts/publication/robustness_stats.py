"""Shared paired measurements for Experiment E."""

from __future__ import annotations

from collections import Counter

import numpy as np

from baselines.metrics import mcnemar_exact
from publication.common import INVALID, LABELS, SEED
from publication.counterfactuals import EXTERNAL_TRANSFORMS, PRESERVING
from publication.stats import N_BOOT, _ci, _metrics, _weights, holm, score

MODELS = ("logreg", "linearsvm")
SPLITS = ("random", "grouped", "strict")


def comparison_family() -> list[str]:
    keys = []
    for v in ("raw", "condensed"):
        for m in MODELS:
            for f in ("A", "B"):
                for t in PRESERVING:
                    if v == "condensed" and t == "timestamp":
                        continue
                    keys.append(f"synthetic|{v}|{f}|{m}|{t}")
    for s in SPLITS:
        for m in MODELS:
            for t in EXTERNAL_TRANSFORMS:
                keys.append(f"external|{s}|{m}|{t}")
    for f in ("A", "B"):
        for t in PRESERVING:
            keys.append(f"synthetic|raw|{f}|qwen|{t}")
    for t in EXTERNAL_TRANSFORMS:
        keys.append(f"external|qwen|qwen|{t}")
    for v in ("raw", "condensed"):
        for m in MODELS:
            for f in ("A", "B"):
                keys.append(f"removal|{v}|{f}|{m}")
    # The frozen amendment miscounted this explicitly enumerated family as 144.
    assert len(keys) == 88 and len(set(keys)) == 88
    return keys


def clean(pred, labels):
    return pred if pred in labels else INVALID


def rate(n, d):
    return round(float(n) / d, 4) if d else None


def make_pair(variant: dict, original: str | None, predicted: str | None, labels: list[str], **extra) -> dict:
    truth = variant["category"]
    a, b = clean(original, labels), clean(predicted, labels)
    row = {
        "id": variant["id"],
        "variant_id": variant["variant_id"],
        "family": variant["family"],
        "representation": variant["representation"],
        "transformation": variant["transformation"],
        "cluster": variant["cluster"],
        "true": truth,
        "original_pred": a,
        "pred": b,
        "original_correct": a == truth,
        "correct": b == truth,
        "consistent": a == b and a != INVALID,
        "status": variant["status"],
        "validation_passed": variant["validation"]["valid"],
        "char_change": variant["char_change"],
        "original_input_truncated": variant.get("original_input_truncated"),
        "transformed_input_truncated": variant.get("transformed_input_truncated"),
        "original_output_truncated": None,
        "transformed_output_truncated": None,
    }
    row.update(extra)
    return row


def mm(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """Matrix product avoiding spurious warnings from macOS Accelerate."""
    return np.einsum("ij,jk->ik", a, b, optimize=False)


def cluster_test(values: np.ndarray, clusters: list[str], n_boot: int = N_BOOT) -> float:
    agg = {}
    for x, c in zip(values, clusters):
        agg[str(c)] = agg.get(str(c), 0.0) + float(x)
    d = np.array([agg[c] for c in sorted(agg)])
    if not np.any(d):
        return 1.0
    rng = np.random.RandomState(SEED)
    observed = abs(d.sum())
    extreme = 0
    done = 0
    while done < n_boot:
        size = min(1000, n_boot - done)
        signs = rng.randint(0, 2, size=(size, len(d))) * 2 - 1
        extreme += int(np.count_nonzero(np.abs(mm(signs, d[:, None])[:, 0]) >= observed - 1e-12))
        done += size
    return (extreme + 1) / (n_boot + 1)


def paired_intervals(rows: list[dict], labels: list[str], n_boot: int = N_BOOT) -> dict:
    k = len(labels)
    index = {l: i for i, l in enumerate(labels)}
    clusters = sorted({str(r["cluster"]) for r in rows})
    ci = {c: j for j, c in enumerate(clusters)}
    a = np.zeros((len(clusters), k, k + 1))
    b = np.zeros_like(a)
    extra = np.zeros((len(clusters), 2))
    for r in rows:
        j = ci[str(r["cluster"])]
        y = index[r["true"]]
        a[j, y, index.get(r["original_pred"], k)] += 1
        b[j, y, index.get(r["pred"], k)] += 1
        extra[j] += (int(r["consistent"]), 1)
    af, bf = a.reshape(len(clusters), -1), b.reshape(len(clusters), -1)
    parts = {"accuracy_change": [], "macro_f1_change": [], "consistency": []}
    for w in _weights(len(clusters), n_boot, SEED):
        ma, mb = _metrics(mm(w, af), k), _metrics(mm(w, bf), k)
        parts["accuracy_change"].append(mb["accuracy"] - ma["accuracy"])
        parts["macro_f1_change"].append(mb["macro_f1"] - ma["macro_f1"])
        e = mm(w, extra)
        parts["consistency"].append(e[:, 0] / e[:, 1])
    return {name: _ci(np.concatenate(vals)) for name, vals in parts.items()}


def summarize_pairs(rows: list[dict], labels: list[str], infer: bool = True) -> dict:
    applicable = [r for r in rows if r["status"] != "not_applicable"]
    counts = Counter(r["status"] for r in rows)
    base = {
        "n_total": len(rows),
        "n": len(applicable),
        "changed": counts["changed"],
        "unchanged": counts["unchanged"],
        "not_applicable": counts["not_applicable"],
        "validation_failures": sum(not r["validation_passed"] for r in rows),
    }
    if not applicable:
        return base
    rr = applicable
    n = len(rr)
    original = [{"id": r["id"], "true": r["true"], "pred": r["original_pred"], "cluster": r["cluster"]} for r in rr]
    changed = [{"id": r["id"], "true": r["true"], "pred": r["pred"], "cluster": r["cluster"]} for r in rr]
    sa, sb = score(original, labels), score(changed, labels)
    c2i = sum(r["original_correct"] and not r["correct"] for r in rr)
    i2c = sum(not r["original_correct"] and r["correct"] for r in rr)
    i2i = sum(
        not r["original_correct"] and not r["correct"] and r["original_pred"] != r["pred"]
        for r in rr
    )
    n_correct = sum(r["original_correct"] for r in rr)

    def trunc(key):
        vals = [r.get(key) for r in rr if r.get(key) is not None]
        return int(sum(bool(v) for v in vals)) if vals else None

    base.update({
        "clusters": len({str(r["cluster"]) for r in rr}),
        "original_accuracy": sa["accuracy"],
        "transformed_accuracy": sb["accuracy"],
        "accuracy_change": round(sb["accuracy"] - sa["accuracy"], 4),
        "original_macro_f1": sa["macro_f1"],
        "transformed_macro_f1": sb["macro_f1"],
        "macro_f1_change": round(sb["macro_f1"] - sa["macro_f1"], 4),
        "consistency": rate(sum(r["consistent"] for r in rr), n),
        "correct_to_incorrect": c2i,
        "incorrect_to_correct": i2c,
        "incorrect_to_different_incorrect": i2i,
        "correct_to_incorrect_rate": rate(c2i, n),
        "incorrect_to_correct_rate": rate(i2c, n),
        "correct_to_incorrect_given_correct": rate(c2i, n_correct),
        "incorrect_to_correct_given_incorrect": rate(i2c, n - n_correct),
        "original_invalid": sa["invalid"],
        "transformed_invalid": sb["invalid"],
        "original_invalid_rate": sa["invalid_rate"],
        "transformed_invalid_rate": sb["invalid_rate"],
        "original_input_truncated": trunc("original_input_truncated"),
        "transformed_input_truncated": trunc("transformed_input_truncated"),
        "original_output_truncated": trunc("original_output_truncated"),
        "transformed_output_truncated": trunc("transformed_output_truncated"),
        "mean_char_change": round(float(np.mean([r["char_change"] for r in rr])), 3),
    })
    if infer:
        mc = mcnemar_exact([r["original_correct"] for r in rr], [r["correct"] for r in rr])
        base.update({
            "mcnemar": mc,
            "p_mcnemar": mc["p_exact"],
            "p_cluster_sign_flip": cluster_test(
                np.array([int(r["correct"]) - int(r["original_correct"]) for r in rr]),
                [r["cluster"] for r in rr],
            ),
            "ci95": paired_intervals(rr, labels),
            "n_boot": N_BOOT,
        })
    return base


def full_summary(rows: list[dict], labels: list[str], infer: bool = True) -> dict:
    out = summarize_pairs(rows, labels, infer=infer)
    out["subsets"] = {
        "changed": summarize_pairs([r for r in rows if r["status"] == "changed"], labels, infer=False),
        "unchanged": summarize_pairs([r for r in rows if r["status"] == "unchanged"], labels, infer=False),
        "valid": summarize_pairs([r for r in rows if r["validation_passed"]], labels, infer=False),
    }
    return out


def confidence(pipe, texts: list[str], original: list[str] | None = None) -> tuple[list[str], list[dict]]:
    if not texts:
        return [], []
    pred = [str(p) for p in pipe.predict(texts)]
    reference = original if original is not None else pred
    classes = [str(c) for c in pipe.classes_]
    out = []
    if hasattr(pipe, "predict_proba"):
        probs = pipe.predict_proba(texts)
        for p, ref, values in zip(pred, reference, probs):
            out.append({
                "type": "probability",
                "predicted": float(values[classes.index(p)]),
                "original_prediction": float(values[classes.index(ref)]),
            })
    else:
        decisions = np.asarray(pipe.decision_function(texts))
        if decisions.ndim == 1:
            decisions = np.stack([-decisions, decisions], axis=1)
        for p, ref, values in zip(pred, reference, decisions):
            ordered = np.sort(values)
            out.append({
                "type": "decision_score",
                "predicted": float(values[classes.index(p)]),
                "original_prediction": float(values[classes.index(ref)]),
                "margin": float(ordered[-1] - ordered[-2]),
            })
    return pred, out


def persists(r: dict) -> bool:
    return r["pred"] == r["original_pred"] and r["pred"] != INVALID


def removal_summary(rows: list[dict], infer: bool = True) -> dict:
    if not rows:
        return {"n": 0}
    n = len(rows)
    benign = "Benign Activity" if any(r["representation"] != "binary" for r in rows) else "Non-Attack"
    out = {
        "n": n,
        "clusters": len({str(r["cluster"]) for r in rows}),
        "validation_failures": sum(not r["validation_passed"] for r in rows),
        "original_prediction_persists": sum(persists(r) for r in rows),
        "persistence_rate": rate(sum(persists(r) for r in rows), n),
        "reference_attack_predicted": sum(r["pred"] == r["true"] for r in rows),
        "any_attack_predicted": sum(r["pred"] not in (benign, INVALID) for r in rows),
        "benign_or_non_attack_predicted": sum(r["pred"] == benign for r in rows),
        "invalid": sum(r["pred"] == INVALID for r in rows),
        "prediction_distribution": dict(sorted(Counter(r["pred"] for r in rows).items())),
        "label_policy": "Original category retained only as a reference; no new ground-truth label assigned.",
    }
    conf = [r for r in rows if r.get("original_confidence") and r.get("transformed_confidence")]
    if conf:
        kind = conf[0]["original_confidence"]["type"]
        changes = {}
        for field in ("predicted", "original_prediction", "margin"):
            if field in conf[0]["original_confidence"]:
                a = np.array([r["original_confidence"][field] for r in conf])
                b = np.array([r["transformed_confidence"][field] for r in conf])
                changes[field] = {
                    "original_mean": round(float(a.mean()), 4),
                    "transformed_mean": round(float(b.mean()), 4),
                    "mean_change": round(float((b - a).mean()), 4),
                }
        out["confidence"] = {"type": kind, **changes}
    else:
        out["confidence"] = None
    if infer:
        clusters = sorted({str(r["cluster"]) for r in rows})
        ci = {c: j for j, c in enumerate(clusters)}
        agg = np.zeros((len(clusters), 2))
        for r in rows:
            agg[ci[str(r["cluster"])]] += (int(persists(r)), 1)
        vals = np.concatenate([(mm(w, agg))[:, 0] / (mm(w, agg))[:, 1] for w in _weights(len(clusters), N_BOOT, SEED)])
        out["persistence_ci95"] = _ci(vals)
    return out


def compare_removal(evidence: list[dict], control: list[dict]) -> dict:
    emap = {r["id"]: r for r in evidence}
    cmap = {r["id"]: r for r in control}
    if set(emap) != set(cmap):
        raise ValueError("Evidence removal and control IDs differ")
    ids = [r["id"] for r in evidence]
    a = [persists(cmap[i]) for i in ids]
    b = [persists(emap[i]) for i in ids]
    clusters = [emap[i]["cluster"] for i in ids]
    unique = sorted(set(clusters))
    ci = {c: j for j, c in enumerate(unique)}
    agg = np.zeros((len(unique), 2))
    diff = np.array([int(y) - int(x) for x, y in zip(a, b)])
    for c, d in zip(clusters, diff):
        agg[ci[c]] += (d, 1)
    vals = np.concatenate([(mm(w, agg))[:, 0] / (mm(w, agg))[:, 1] for w in _weights(len(unique), N_BOOT, SEED)])
    mc = mcnemar_exact(a, b)
    return {
        "n": len(ids),
        "control_persistence": rate(sum(a), len(ids)),
        "evidence_removal_persistence": rate(sum(b), len(ids)),
        "difference_evidence_minus_control": round(float(diff.mean()), 4),
        "difference_ci95": _ci(vals),
        "mcnemar": mc,
        "p_mcnemar": mc["p_exact"],
        "p_cluster_sign_flip": cluster_test(diff, clusters),
    }


def collect_corrections(extra: dict | None = None) -> dict:
    """Correct across the fixed amendment family, including pending tests."""
    from publication.common import latest_run, read_json

    found = {}
    for kind in ("synthetic", "external", "qwen_import"):
        run = latest_run("exp_e", kind)
        if run is not None:
            summary = read_json(run / "summary.json")
            found.update(summary.get("tests", {}))
    if extra:
        found.update(extra)
    keys = comparison_family()
    out = {"family_size": len(keys), "alpha": 0.05, "comparisons": {}}
    adjusted = {}
    for test in ("p_mcnemar", "p_cluster_sign_flip"):
        adjusted[test] = holm({
            k: found.get(k, {}).get(test) for k in keys
        })
    for k in keys:
        out["comparisons"][k] = {
            "status": "complete" if k in found else "pending",
            "p_mcnemar": found.get(k, {}).get("p_mcnemar"),
            "p_mcnemar_holm": adjusted["p_mcnemar"][k],
            "p_cluster_sign_flip": found.get(k, {}).get("p_cluster_sign_flip"),
            "p_cluster_sign_flip_holm": adjusted["p_cluster_sign_flip"][k],
        }
    return out


def test_values(summary: dict) -> dict:
    return {
        "p_mcnemar": summary["p_mcnemar"],
        "p_cluster_sign_flip": summary["p_cluster_sign_flip"],
    }
