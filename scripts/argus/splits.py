"""Deterministic train/validation/test assignment."""

from __future__ import annotations

import hashlib

from argus.constants import INCIDENTS_PER_CLASS, SPLIT_RATIOS


def assign_split(category: str, index: int, seed: int) -> str:
    """
    Assign split per (category, index) without cross-split scenario leakage.
    Within each class: 80 train, 10 validation, 10 test (shuffled indices).
    """
    digest = hashlib.sha256(f"{seed}:{category}:splits".encode()).hexdigest()
    rng_seed = int(digest[:8], 16)
    order = _shuffled_range(INCIDENTS_PER_CLASS, rng_seed)

    position = order.index(index % INCIDENTS_PER_CLASS)
    train_end = int(INCIDENTS_PER_CLASS * SPLIT_RATIOS["train"])
    val_end = train_end + int(INCIDENTS_PER_CLASS * SPLIT_RATIOS["validation"])

    if position < train_end:
        return "train"
    if position < val_end:
        return "validation"
    return "test"


def _shuffled_range(n: int, seed: int) -> list[int]:
    items = list(range(n))
    state = seed
    for i in range(n - 1, 0, -1):
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        j = state % (i + 1)
        items[i], items[j] = items[j], items[i]
    return items
