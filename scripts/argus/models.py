"""Data models for Argus incidents and dataset records."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class IncidentIdentity:
    """Consistent entities reused across an incident's telemetry."""

    primary_user: str
    secondary_users: tuple[str, ...]
    internal_ip: str
    attacker_ip: str
    primary_host: str
    secondary_hosts: tuple[str, ...]
    domain: str
    employee_id: str
    country: str


@dataclass
class LogEvent:
    """Single telemetry line with provenance metadata."""

    timestamp: datetime
    source: str
    content: str
    is_noise: bool = False
    is_evidence: bool = True
    tags: tuple[str, ...] = field(default_factory=tuple)


@dataclass
class Incident:
    """Structured incident before JSONL serialization."""

    scenario_id: str
    category: str
    split: str
    severity: str
    mitre: list[str]
    confidence: int
    reasoning: str
    identity: IncidentIdentity
    events: list[LogEvent] = field(default_factory=list)

    def sorted_events(self) -> list[LogEvent]:
        return sorted(self.events, key=lambda e: e.timestamp)

    def raw_log_text(self) -> str:
        return "\n".join(e.content for e in self.sorted_events())

    def source_set(self) -> set[str]:
        return {e.source for e in self.events}


@dataclass
class DatasetRecord:
    """JSONL-ready training record."""

    messages: list[dict[str, str]]
    metadata: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {"messages": self.messages, "metadata": self.metadata}

    @classmethod
    def from_incident(
        cls,
        incident: Incident,
        user_content: str,
        variant: str = "raw",
    ) -> DatasetRecord:
        import json

        from argus.constants import SYSTEM_PROMPT

        assistant = {"attack_type": incident.category}
        metadata: dict[str, Any] = {
            "scenario_id": incident.scenario_id,
            "category": incident.category,
            "split": incident.split,
            "variant": variant,
            "source_count": len(incident.source_set()),
            "sources": sorted(incident.source_set()),
        }
        return cls(
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_content},
                {
                    "role": "assistant",
                    "content": json.dumps(assistant, ensure_ascii=False, separators=(",", ":")),
                },
            ],
            metadata=metadata,
        )
