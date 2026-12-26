"""Smart truncation and token budget enforcement."""

from __future__ import annotations

import re
from collections import Counter
from typing import Callable

from argus.tokens import count_tokens

MAX_RETRIES = 10

# Patterns removed first during truncation (noisy repetition)
_DROP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ssh_fail", re.compile(r"Failed password|authentication failure|UserLoginFailed|result=FAIL", re.I)),
    ("firewall_deny", re.compile(r"action=deny|FW-EDGE action=deny", re.I)),
    ("vpn_fail", re.compile(r"VPN-GW.*result=FAIL|action=AUTH result=FAIL", re.I)),
    ("suricata", re.compile(r"suricata|IDS alert", re.I)),
    ("cloudtrail", re.compile(r'"eventName"|GetObject|ConsoleLogin', re.I)),
    ("chunk_upload", re.compile(r"chunk_upload|bytes_sent=", re.I)),
    ("apache_noise", re.compile(r"GET /health|GET /dashboard", re.I)),
)


def enforce_token_budget(
    text: str,
    max_tokens: int,
    regenerate: Callable[[], str] | None = None,
    max_retries: int = MAX_RETRIES,
) -> str:
    """Regenerate up to max_retries times, then truncate intelligently."""
    for attempt in range(max_retries):
        if count_tokens(text) <= max_tokens:
            return text
        if regenerate is not None and attempt < max_retries - 1:
            text = regenerate()
        else:
            return smart_truncate(text, max_tokens)
    return smart_truncate(text, max_tokens)


def smart_truncate(text: str, max_tokens: int) -> str:
    """Trim text to fit max_tokens while preserving attack indicators."""
    if count_tokens(text) <= max_tokens:
        return text

    lines = text.split("\n")

    # Pass 1: collapse long JSON/XML payloads inline
    trimmed = [_shorten_payload(line) for line in lines]
    text = "\n".join(trimmed)
    if count_tokens(text) <= max_tokens:
        return text

    # Pass 2: drop repetitive low-value lines (keep first of each pattern)
    kept: list[str] = []
    seen_patterns: set[str] = set()
    for line in trimmed:
        drop_key = _drop_key(line)
        if drop_key and drop_key in seen_patterns:
            continue
        if drop_key:
            seen_patterns.add(drop_key)
        kept.append(line)

    text = "\n".join(kept)
    if count_tokens(text) <= max_tokens:
        return text

    # Pass 3: remove from middle, preserve header/footer and indicator lines
    priority = [
        i for i, line in enumerate(kept)
        if any(k in line for k in ("Alert", "riskDetection", "DLP", "CASB", "MITRE", "Indicator", "Timeline", "INCIDENT", "Summary"))
    ]
    priority_set = set(priority)
    while count_tokens("\n".join(kept)) > max_tokens and len(kept) > 8:
        removed = False
        for i in range(len(kept) // 2, len(kept) - 2):
            if i in priority_set:
                continue
            kept.pop(i)
            removed = True
            break
        if not removed:
            break

    text = "\n".join(kept)
    if count_tokens(text) <= max_tokens:
        return text

    # Pass 4: hard char cut as last resort
    while count_tokens(text) > max_tokens and len(text) > 200:
        text = text[: int(len(text) * 0.92)].rsplit("\n", 1)[0]

    return text.strip()


def cap_log_lines(lines: list[str], max_lines: int) -> list[str]:
    """Keep header/summary lines and cap telemetry samples."""
    if len(lines) <= max_lines:
        return lines
    header = [l for l in lines if l.startswith("===") or l.startswith("[") and not l.startswith("[20")]
    body = [l for l in lines if l not in header]
    budget = max(0, max_lines - len(header))
    return header + body[:budget]


def summarize_repeated_lines(lines: list[str]) -> list[str]:
    """Collapse near-duplicate log lines into 'pattern xN' summary entries."""
    buckets: Counter[str] = Counter()
    samples: dict[str, str] = {}
    order: list[str] = []

    for line in lines:
        if not line.strip() or line.startswith("===") or line.startswith("["):
            continue
        key = _normalize_for_bucket(line)
        buckets[key] += 1
        if key not in samples:
            samples[key] = line
            order.append(key)

    out: list[str] = []
    for key in order:
        count = buckets[key]
        label = _bucket_label(key)
        if count > 3:
            out.append(f"[AGG] {label} x{count}")
            out.append(samples[key])
        elif count > 1:
            out.append(f"[AGG] {label} x{count}")
            out.append(samples[key])
        else:
            out.append(samples[key])
    return out


def _drop_key(line: str) -> str | None:
    for name, pat in _DROP_PATTERNS:
        if pat.search(line):
            return name
    return None


def _shorten_payload(line: str) -> str:
    if len(line) <= 220:
        return line
    if line.strip().startswith("{") or "<Event>" in line:
        return line[:180] + " ... [truncated]"
    return line[:220] + " ..."


def _normalize_for_bucket(line: str) -> str:
    s = re.sub(r"\d{4}-\d{2}-\d{2}T[\d:.]+Z", "<TS>", line)
    s = re.sub(r"\b\d+\b", "<N>", s)
    s = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<IP>", s)
    return s[:100]


def _bucket_label(key: str) -> str:
    if "Failed password" in key or "UserLoginFailed" in key or "result=FAIL" in key:
        return "Failed login"
    if "action=deny" in key:
        return "Firewall deny"
    if "Accepted" in key or "Success" in key:
        return "Successful auth"
    if "suricata" in key.lower():
        return "Suricata alert"
    if "GetObject" in key:
        return "CloudTrail GetObject"
    if "chunk_upload" in key:
        return "Proxy chunk upload"
    return "Log event"
