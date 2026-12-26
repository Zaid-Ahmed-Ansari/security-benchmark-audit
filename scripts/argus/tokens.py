"""Token counting utilities."""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Callable


@lru_cache(maxsize=1)
def _get_encoder() -> Callable[[str], list[int]] | None:
    try:
        import tiktoken

        enc = tiktoken.get_encoding("cl100k_base")
        return enc.encode
    except ImportError:
        return None


def count_tokens(text: str, tokenizer=None) -> int:
    """Count tokens using HF tokenizer, tiktoken, or chars/4 heuristic."""
    if tokenizer is not None:
        encoded = tokenizer(text, add_special_tokens=False)
        if isinstance(encoded, dict):
            return len(encoded["input_ids"])
        return len(encoded)
    encode = _get_encoder()
    if encode is not None:
        return len(encode(text))
    return max(1, len(text) // 4)


def count_record_user_tokens(record: dict, tokenizer=None) -> int:
    user = next(m["content"] for m in record["messages"] if m["role"] == "user")
    return count_tokens(user, tokenizer)


def print_token_report(records: list[dict], name: str) -> None:
    """Print dataset token statistics in research-friendly format."""
    counts = [count_record_user_tokens(r) for r in records]
    if not counts:
        print(f"{name}\n0\navg: 0\nmin: 0\nmax: 0")
        return
    avg = round(sum(counts) / len(counts), 1)
    print(
        f"{name}\n"
        f"{len(records)}\n"
        f"avg: {avg}\n"
        f"min: {min(counts)}\n"
        f"max: {max(counts)}"
    )
