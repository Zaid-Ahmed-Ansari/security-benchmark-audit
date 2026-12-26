"""Shared classification metrics for ARGUS baselines."""

from __future__ import annotations

import math
from typing import Any, Sequence

from argus.constants import CATEGORIES

LABELS = [c[0] for c in CATEGORIES]


def wilson_interval(k: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    if n <= 0:
        return None
    ph = k / n
    den = 1 + z * z / n
    centre = ph + z * z / (2 * n)
    marg = z * math.sqrt((ph * (1 - ph) + z * z / (4 * n)) / n)
    return round((centre - marg) / den, 4), round((centre + marg) / den, 4)


def classification_report(
    y_true: Sequence[str],
    y_pred: Sequence[str],
    labels: Sequence[str] | None = None,
) -> dict[str, Any]:
    labels = list(labels or LABELS)
    n = len(y_true)
    if n != len(y_pred):
        raise ValueError("y_true and y_pred length mismatch")

    correct = sum(1 for t, p in zip(y_true, y_pred) if t == p)
    per: dict[str, Any] = {}
    precisions: list[float] = []
    recalls: list[float] = []
    f1s: list[float] = []
    supports: list[int] = []

    for lab in labels:
        tp = sum(1 for t, p in zip(y_true, y_pred) if t == lab and p == lab)
        fp = sum(1 for t, p in zip(y_true, y_pred) if t != lab and p == lab)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t == lab and p != lab)
        support = sum(1 for t in y_true if t == lab)
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        per[lab] = {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "support": support,
            "tp": tp,
            "fp": fp,
            "fn": fn,
        }
        precisions.append(prec)
        recalls.append(rec)
        f1s.append(f1)
        supports.append(support)

    tot_support = sum(supports) or 1
    macro_p = sum(precisions) / len(labels)
    macro_r = sum(recalls) / len(labels)
    macro_f1 = sum(f1s) / len(labels)
    weighted_f1 = sum(f * s for f, s in zip(f1s, supports)) / tot_support

    # Confusion matrix rows = true, cols = pred
    index = {lab: i for i, lab in enumerate(labels)}
    matrix = [[0 for _ in labels] for _ in labels]
    for t, p in zip(y_true, y_pred):
        if t in index and p in index:
            matrix[index[t]][index[p]] += 1

    return {
        "n": n,
        "accuracy": round(correct / n, 4) if n else 0.0,
        "wilson_95": wilson_interval(correct, n),
        "macro_precision": round(macro_p, 4),
        "macro_recall": round(macro_r, 4),
        "macro_f1": round(macro_f1, 4),
        "weighted_f1": round(weighted_f1, 4),
        "per_class": per,
        "labels": list(labels),
        "confusion_matrix": matrix,
        "correct": correct,
    }


def mcnemar_exact_counts(n01: int, n10: int) -> dict[str, Any]:
    """Exact two-sided McNemar from discordant counts (Binomial n, p=0.5).

    Uses integer binomial coefficients and Decimal division so tiny p-values
    are not destroyed by binary float rounding or ``round(..., 6)``.
    """
    from decimal import Decimal, getcontext
    from math import comb

    getcontext().prec = 80
    n = n01 + n10
    if n == 0:
        p_dec = Decimal(1)
    else:
        k = min(n01, n10)
        # two-sided: 2 * sum_{i=0..k} C(n,i) / 2^n, capped at 1
        tail = sum(comb(n, i) for i in range(0, k + 1))
        numer = Decimal(2 * tail)
        denom = Decimal(1 << n)  # exact power of two
        p_dec = min(Decimal(1), numer / denom)
    p_float = float(p_dec)  # may underflow to 0.0 for extreme tails; use scientific field
    return {
        "b_fixes_a_miss": n01,
        "a_fixes_b_miss": n10,
        "discordant": n,
        "p_exact": p_float,
        "p_exact_scientific": format(p_dec, ".6e"),
        "p_exact_decimal": format(p_dec, "f"),
        "method": "exact_two_sided_binomial_p0.5_decimal",
    }


def mcnemar_exact(correct_a: Sequence[bool], correct_b: Sequence[bool]) -> dict[str, Any]:
    """Exact two-sided McNemar on paired correctness flags."""
    n01 = n10 = 0
    for a, b in zip(correct_a, correct_b):
        if (not a) and b:
            n01 += 1
        elif a and (not b):
            n10 += 1
    return mcnemar_exact_counts(n01, n10)
