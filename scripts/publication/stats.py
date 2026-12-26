"""Classification metrics and grouped statistical inference."""

from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from baselines.metrics import classification_report, mcnemar_exact  # noqa: E402
from publication.common import BINARY, INVALID, SEED  # noqa: E402

N_BOOT = 10000


def score(rows: list[dict], labels: list[str]) -> dict:
    y = [r["true"] for r in rows]
    p = [r["pred"] if r.get("pred") in labels else INVALID for r in rows]
    report = classification_report(y, p, labels=labels)
    index = {lab: i for i, lab in enumerate(labels)}
    invalid_col = [0] * len(labels)
    for t, q in zip(y, p):
        if q == INVALID:
            invalid_col[index[t]] += 1
    report["confusion_matrix_with_invalid"] = [
        row + [invalid_col[i]] for i, row in enumerate(report["confusion_matrix"])
    ]
    report["confusion_columns"] = list(labels) + [INVALID]
    n = len(rows)
    invalid = sum(q == INVALID for q in p)
    report["invalid"] = invalid
    report["invalid_rate"] = round(invalid / n, 4) if n else None

    if list(labels) == BINARY:
        tp = sum(t == "Attack" and q == "Attack" for t, q in zip(y, p))
        fp = sum(t == "Non-Attack" and q == "Attack" for t, q in zip(y, p))
        pos = sum(t == "Attack" for t in y)
        neg = sum(t == "Non-Attack" for t in y)
        report["binary"] = {
            "tpr": round(tp / pos, 4) if pos else None,
            "fpr": round(fp / neg, 4) if neg else None,
            "attack_precision": report["per_class"]["Attack"]["precision"],
            "attack_f1": report["per_class"]["Attack"]["f1"],
        }

    parsed = [r for r, q in zip(rows, p) if q != INVALID]
    if invalid:
        secondary = classification_report(
            [r["true"] for r in parsed], [r["pred"] for r in parsed], labels=labels
        ) if parsed else None
        report["parsed_only"] = None if secondary is None else {
            k: secondary[k] for k in ("n", "accuracy", "macro_precision", "macro_recall", "macro_f1")
        }
    else:
        report["parsed_only"] = {
            k: report[k] for k in ("n", "accuracy", "macro_precision", "macro_recall", "macro_f1")
        } if n else None

    for key in ("input_tokens", "output_tokens", "latency_sec"):
        vals = [r[key] for r in rows if r.get(key) is not None]
        report[key] = {
            "mean": round(float(np.mean(vals)), 4),
            "median": round(float(np.median(vals)), 4),
            "total": round(float(np.sum(vals)), 4),
            "n": len(vals),
        } if vals else None
    return report


def _encode(rows: list[dict], labels: list[str]) -> tuple[np.ndarray, list[str]]:
    k = len(labels)
    index = {lab: i for i, lab in enumerate(labels)}
    clusters = sorted({str(r["cluster"]) for r in rows})
    cindex = {c: i for i, c in enumerate(clusters)}
    cm = np.zeros((len(clusters), k, k + 1), dtype=np.float64)
    for r in rows:
        q = index.get(r.get("pred"), k)
        cm[cindex[str(r["cluster"])], index[r["true"]], q] += 1
    return cm, clusters


def _metrics(flat: np.ndarray, k: int) -> dict[str, np.ndarray]:
    cm = flat.reshape(-1, k, k + 1)
    tp = np.stack([cm[:, i, i] for i in range(k)], axis=1)
    support = cm.sum(axis=2)
    predicted = cm[:, :, :k].sum(axis=1)
    total = cm.sum(axis=(1, 2))
    precision = np.divide(tp, predicted, out=np.zeros_like(tp), where=predicted > 0)
    recall = np.divide(tp, support, out=np.zeros_like(tp), where=support > 0)
    f1 = np.divide(2 * tp, predicted + support, out=np.zeros_like(tp), where=(predicted + support) > 0)
    return {
        "accuracy": tp.sum(axis=1) / total,
        "macro_f1": f1.mean(axis=1),
        "macro_precision": precision.mean(axis=1),
        "macro_recall": recall.mean(axis=1),
    }


def _weights(c: int, n_boot: int, seed: int):
    rng = np.random.RandomState(seed)
    chunk = max(1, min(500, int(2_000_000 / max(c, 1))))
    done = 0
    while done < n_boot:
        size = min(chunk, n_boot - done)
        yield rng.multinomial(c, np.full(c, 1.0 / c), size=size).astype(np.float64)
        done += size


def _ci(values: np.ndarray) -> list[float]:
    lo, hi = np.percentile(values, [2.5, 97.5])
    return [round(float(lo), 4), round(float(hi), 4)]


def bootstrap(rows: list[dict], labels: list[str], n_boot: int = N_BOOT, seed: int = SEED) -> dict:
    cm, clusters = _encode(rows, labels)
    c, k, _ = cm.shape
    flat = cm.reshape(c, -1)
    parts = defaultdict(list)
    for w in _weights(c, n_boot, seed):
        for name, vals in _metrics(w @ flat, k).items():
            parts[name].append(vals)
    return {
        "method": "percentile cluster bootstrap",
        "n_boot": n_boot,
        "seed": seed,
        "clusters": c,
        "ci95": {name: _ci(np.concatenate(vals)) for name, vals in parts.items()},
    }


def _distribution(rows: list[dict], labels: list[str], n_boot: int, seed: int) -> np.ndarray:
    cm, _ = _encode(rows, labels)
    c, k, _ = cm.shape
    flat = cm.reshape(c, -1)
    return np.concatenate([_metrics(w @ flat, k)["accuracy"] for w in _weights(c, n_boot, seed)])


def paired(a: list[dict], b: list[dict], labels: list[str], n_boot: int = N_BOOT, seed: int = SEED) -> dict:
    """Compare a and b on identical examples. Difference is b minus a."""
    amap = {r["id"]: r for r in a}
    bmap = {r["id"]: r for r in b}
    if set(amap) != set(bmap):
        raise ValueError("Paired comparison requires identical example IDs")
    ids = [r["id"] for r in a]
    aa = [amap[i] for i in ids]
    bb = [bmap[i] for i in ids]
    for x, y in zip(aa, bb):
        if x["true"] != y["true"]:
            raise ValueError(f"Gold label mismatch for {x['id']}")
    ca = [r.get("pred") == r["true"] for r in aa]
    cb = [r.get("pred") == r["true"] for r in bb]
    mc = mcnemar_exact(ca, cb)

    clusters = sorted({str(r["cluster"]) for r in aa})
    ci = {c: i for i, c in enumerate(clusters)}
    agg = np.zeros((len(clusters), 3), dtype=np.float64)
    for r, x, y in zip(aa, ca, cb):
        j = ci[str(r["cluster"])]
        agg[j] += (int(y) - int(x), 1, 0)
    diffs = []
    for w in _weights(len(clusters), n_boot, seed):
        s = w @ agg
        diffs.append(s[:, 0] / s[:, 1])
    diff = np.concatenate(diffs)

    rng = np.random.RandomState(seed)
    d = agg[:, 0]
    observed = abs(d.sum())
    extreme = 0
    done = 0
    while done < n_boot:
        size = min(500, n_boot - done)
        signs = rng.randint(0, 2, size=(size, len(d))) * 2 - 1
        stats = np.abs(signs @ d)
        extreme += int(np.count_nonzero(stats >= observed - 1e-12))
        done += size
    p_group = 1.0 if observed == 0 and not np.any(d) else (extreme + 1) / (n_boot + 1)

    return {
        "n": len(ids),
        "clusters": len(clusters),
        "accuracy_a": round(float(np.mean(ca)), 4),
        "accuracy_b": round(float(np.mean(cb)), 4),
        "difference_b_minus_a": round(float(np.mean(cb) - np.mean(ca)), 4),
        "difference_ci95": _ci(diff),
        "mcnemar": mc,
        "p_mcnemar": mc["p_exact"],
        "p_cluster_sign_flip": p_group,
    }


def unpaired(a: list[dict], b: list[dict], labels: list[str], n_boot: int = N_BOOT, seed: int = SEED) -> dict:
    da = _distribution(a, labels, n_boot, seed)
    db = _distribution(b, labels, n_boot, seed + 1)
    acc_a = float(np.mean([r.get("pred") == r["true"] for r in a]))
    acc_b = float(np.mean([r.get("pred") == r["true"] for r in b]))
    return {
        "n_a": len(a),
        "n_b": len(b),
        "accuracy_a": round(acc_a, 4),
        "accuracy_b": round(acc_b, 4),
        "difference_b_minus_a": round(acc_b - acc_a, 4),
        "difference_ci95": _ci(db - da),
        "method": "independent cluster bootstrap; descriptive",
    }


def holm(pvalues: dict[str, float | None]) -> dict[str, float | None]:
    """Holm adjustment. Missing tests remain in the family as p=1."""
    m = len(pvalues)
    ordered = sorted(pvalues, key=lambda k: (1.0 if pvalues[k] is None else pvalues[k], k))
    out = {}
    running = 0.0
    for rank, key in enumerate(ordered):
        p = 1.0 if pvalues[key] is None else pvalues[key]
        running = max(running, min(1.0, (m - rank) * p))
        out[key] = None if pvalues[key] is None else running
    return out
