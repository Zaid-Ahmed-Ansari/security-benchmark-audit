"""Deterministic identity and network artifact generation."""

from __future__ import annotations

import hashlib
import random
from datetime import datetime, timedelta

from argus.constants import COUNTRIES, FIRST_NAMES, LAST_NAMES, TLDS
from argus.models import IncidentIdentity


def _rng(category: str, index: int, seed: int) -> random.Random:
    digest = hashlib.sha256(f"{seed}:{category}:{index}:identity".encode()).hexdigest()
    return random.Random(int(digest[:16], 16))


def make_identity(category: str, index: int, seed: int) -> IncidentIdentity:
    rng = _rng(category, index, seed)
    first = rng.choice(FIRST_NAMES)
    last = rng.choice(LAST_NAMES)
    primary_user = f"{first}.{last}"
    secondary_users = tuple(
        f"{rng.choice(FIRST_NAMES)}.{rng.choice(LAST_NAMES)}" for _ in range(rng.randint(1, 3))
    )
    domain = rng.choice(TLDS)
    return IncidentIdentity(
        primary_user=primary_user,
        secondary_users=secondary_users,
        internal_ip=_private_ip(rng),
        attacker_ip=_public_ip(rng),
        primary_host=f"{rng.choice(['ws', 'srv', 'laptop', 'vm', 'app'])}-{rng.randint(1, 99):02d}.{domain}",
        secondary_hosts=tuple(
            f"{rng.choice(['ws', 'srv', 'fs', 'dc'])}-{rng.randint(1, 99):02d}.{domain}" for _ in range(2)
        ),
        domain=domain,
        employee_id=f"E{10000 + index}",
        country=rng.choice(COUNTRIES),
    )


def base_time(category: str, index: int, seed: int) -> datetime:
    rng = _rng(category, index, seed + 1)
    month = 1 + (index % 12)
    day = 1 + (index % 28)
    hour = rng.randint(0, 23)
    return datetime(2025, month, day, hour, 0, 0)


def ts(base: datetime, rng: random.Random, minute_offset: int = 0) -> str:
    delta = timedelta(
        minutes=minute_offset,
        seconds=rng.randint(0, 59),
        milliseconds=rng.randint(0, 999),
    )
    t = base + delta
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def _private_ip(rng: random.Random) -> str:
    choice = rng.randint(0, 2)
    if choice == 0:
        return f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    if choice == 1:
        return f"172.{rng.randint(16, 31)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    return f"192.168.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def _public_ip(rng: random.Random) -> str:
    return f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
