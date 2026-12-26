#!/usr/bin/env python3
"""Template-family assignment, exact duplicates, and MinHash near duplicates."""

from __future__ import annotations

import argparse
import random
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from publication.common import (  # noqa: E402
    SEED, VARIANTS, dataset_path, digest, family_id, finish, load_family,
    new_run, start_meta, user_text, write_json,
)
from validate_v3_leakage import normalize  # noqa: E402

THRESHOLD = 0.8
CANDIDATE = 0.6
NUM_PERM = 128
PRIME = 4294967311


def shingles(text: str) -> set[str]:
    if len(text) < 5:
        return {text}
    return {text[i:i + 5] for i in range(len(text) - 4)}


class UnionFind:
    def __init__(self, n: int):
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        a, b = self.find(a), self.find(b)
        if a != b:
            self.parent[max(a, b)] = min(a, b)


def near_duplicates(texts: list[str]) -> dict:
    """Return confirmed near-duplicate pairs and connected-component labels."""
    rng = np.random.RandomState(SEED)
    a = rng.randint(1, 2**31 - 1, size=NUM_PERM).astype(np.uint64)
    b = rng.randint(0, 2**31 - 1, size=NUM_PERM).astype(np.uint64)
    # 31-bit * 32-bit products fit in uint64.
    vocab: dict[str, int] = {}
    sets: list[set[int]] = []
    sig = np.empty((len(texts), NUM_PERM), dtype=np.uint64)
    cache: dict[str, int] = {}

    for i, text in enumerate(texts):
        norm = normalize(text)
        if norm in cache:
            j = cache[norm]
            sets.append(sets[j])
            sig[i] = sig[j]
            continue
        ids = []
        for s in shingles(norm):
            if s not in vocab:
                vocab[s] = len(vocab)
            ids.append(vocab[s])
        current = set(ids)
        sets.append(current)
        # Stable content hashes, independent of vocabulary insertion order.
        ordered = sorted(shingles(norm))
        import zlib
        h = np.fromiter((zlib.crc32(s.encode("utf-8")) for s in ordered), dtype=np.uint64, count=len(ordered))
        mins = np.full(NUM_PERM, np.iinfo(np.uint64).max, dtype=np.uint64)
        for start in range(0, len(h), 512):
            block = h[start:start + 512, None]
            vals = (block * a[None, :] + b[None, :]) % np.uint64(PRIME)
            mins = np.minimum(mins, vals.min(axis=0))
        sig[i] = mins
        cache[norm] = i

    uf = UnionFind(len(texts))
    pairs = []
    candidates = 0
    for i in range(len(texts)):
        if i + 1 == len(texts):
            break
        estimates = np.count_nonzero(sig[i + 1:] == sig[i], axis=1) / NUM_PERM
        for off in np.flatnonzero(estimates >= CANDIDATE):
            j = i + 1 + int(off)
            candidates += 1
            x, y = sets[i], sets[j]
            if x is y:
                exact = 1.0
            else:
                inter = len(x & y)
                exact = inter / (len(x) + len(y) - inter)
            if exact >= THRESHOLD:
                pairs.append((i, j, round(exact, 4)))
                uf.union(i, j)
    roots = [uf.find(i) for i in range(len(texts))]
    return {
        "pairs": pairs,
        "groups": [f"G{r:04d}" for r in roots],
        "candidates": candidates,
    }


def duplicate_summary(texts: list[str]) -> dict:
    out = {}
    for name, values in (
        ("literal", texts),
        ("normalized", [normalize(t) for t in texts]),
    ):
        c = Counter(digest(v) for v in values)
        out[name] = {
            "records": len(values),
            "unique": len(c),
            "duplicate_groups": sum(1 for n in c.values() if n > 1),
            "redundant_records": sum(n - 1 for n in c.values()),
        }
    return out


def subset(rows: list[dict], split: str) -> list[dict]:
    return [r for r in rows if r["metadata"]["split"] == split]


def sid(r: dict) -> str:
    return r["metadata"]["scenario_id"]


def synthetic_splits(a: list[dict], b: list[dict]) -> dict:
    """Build train/test ID lists. Both representations share the same splits."""
    at, bt = subset(a, "train"), subset(b, "train")
    rng = random.Random(SEED)
    a400 = []
    by_class = defaultdict(list)
    for r in at:
        by_class[r["metadata"]["category"]].append(r)
    for category in by_class:
        a400.extend(rng.sample(by_class[category], 40))

    def ids(rows):
        return [sid(r) for r in rows]

    definitions = {
        "A_to_A": (at, subset(a, "test"), False),
        "A_to_B": (at, b, True),
        "B_to_A": (bt, subset(a, "test"), True),
        "B_to_B": (bt, subset(b, "test"), False),
        "mixed_to_A": (at + bt, subset(a, "test"), False),
        "mixed_to_B": (at + bt, subset(b, "test"), False),
        "A400_to_B": (a400, b, True),
    }
    out = {}
    for name, (train, test, held) in definitions.items():
        fam = lambda r: r["metadata"].get("template_family") or family_id("A", r["metadata"]["category"])
        train_ids, test_ids = ids(train), ids(test)
        assert not set(train_ids) & set(test_ids), name
        overlap = sorted({fam(r) for r in train} & {fam(r) for r in test})
        if held and overlap:
            raise SystemExit(f"Held-out family overlap in {name}: {overlap}")
        out[name] = {
            "train": train_ids,
            "test": test_ids,
            "held_out_families": held,
            "shared_families": overlap,
        }
    return out


def main() -> None:
    argparse.ArgumentParser(description=__doc__).parse_args()
    run = new_run("template_audit")
    inputs = [dataset_path(f, v) for f in ("A", "B") for v in VARIANTS]
    meta = start_meta(run, inputs, {"kind": "template_audit", "threshold": THRESHOLD, "num_perm": NUM_PERM})
    summary = {}
    assignments = {}
    split_manifest = None

    for variant in VARIANTS:
        t0 = time.perf_counter()
        a, b = load_family("A", variant), load_family("B", variant)
        rows = a + b
        texts = [user_text(r) for r in rows]
        nd = near_duplicates(texts)
        families = [
            r["metadata"].get("template_family") or family_id("A", r["metadata"]["category"])
            for r in rows
        ]
        n_a = len(a)
        cross = [p for p in nd["pairs"] if (p[0] < n_a) != (p[1] < n_a)]
        different_family = [p for p in nd["pairs"] if families[p[0]] != families[p[1]]]
        index = {sid(r): i for i, r in enumerate(rows)}
        splits = synthetic_splits(a, b)
        if split_manifest is None:
            split_manifest = splits
        elif split_manifest != splits:
            raise SystemExit("Raw and condensed splits differ")

        adjacency = defaultdict(set)
        for i, j, _ in nd["pairs"]:
            adjacency[i].add(j)
            adjacency[j].add(i)

        split_report = {}
        for name, sp in splits.items():
            train = {index[x] for x in sp["train"]}
            test = [index[x] for x in sp["test"]]
            train_norm = {digest(normalize(texts[i])) for i in train}
            train_lit = {digest(texts[i]) for i in train}
            near_ids = [sid(rows[i]) for i in test if adjacency[i] & train]
            split_report[name] = {
                "train_n": len(train),
                "test_n": len(test),
                "shared_families": len(sp["shared_families"]),
                "test_literal_duplicates": sum(digest(texts[i]) in train_lit for i in test),
                "test_normalized_duplicates": sum(digest(normalize(texts[i])) in train_norm for i in test),
                "test_near_duplicates": len(near_ids),
                "test_near_duplicate_ids": near_ids,
            }

        groups = Counter(nd["groups"])
        summary[variant] = {
            **duplicate_summary(texts),
            "families": dict(sorted(Counter(families).items())),
            "near_duplicate_pairs": len(nd["pairs"]),
            "candidate_pairs": nd["candidates"],
            "near_duplicate_groups": len(groups),
            "largest_group": max(groups.values()),
            "cross_A_B_pairs": len(cross),
            "different_family_pairs": len(different_family),
            "different_family_examples": [
                {
                    "a": sid(rows[i]), "b": sid(rows[j]),
                    "family_a": families[i], "family_b": families[j],
                    "jaccard": score,
                }
                for i, j, score in different_family[:20]
            ],
            "splits": split_report,
            "seconds": round(time.perf_counter() - t0, 3),
        }
        assignments[variant] = {
            sid(r): {
                "template_family": families[i],
                "near_duplicate_group": nd["groups"][i],
                "split": r["metadata"]["split"],
                "literal_sha256": digest(texts[i]),
                "normalized_sha256": digest(normalize(texts[i])),
            }
            for i, r in enumerate(rows)
        }
        print(variant, {k: v for k, v in summary[variant].items() if k not in ("splits", "families", "different_family_examples")}, flush=True)

    write_json(run / "summary.json", summary)
    write_json(run / "assignments.json", assignments)
    write_json(run / "split_manifest.json", split_manifest)
    finish(run, meta)
    print(run)


if __name__ == "__main__":
    main()
