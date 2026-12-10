"""Detection result model.

A Detection is a CONFIRMED FINDING: produced by a deterministic Cypher rule
over ingested log events. It is never written or edited by AI. AI-generated
hypotheses live in a separate model/label and are never stored as Detections.

Evidence is split in two, and the UI keeps them visually distinct:

  direct_evidence    statements read straight from logged events
                     ("FS-01 sent 2.26 GB to 198.51.100.23 in 6 sessions")
  inferred_evidence  correlations the logs do NOT prove on their own
                     ("rclone.exe probably generated that traffic: its command
                      line names the destination domain and it started 2 s
                      earlier, but firewall logs carry no process field")
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def detection_id(code: str, *key_parts: Any) -> str:
    """Deterministic ID: same rule + same key entities -> same ID on every run."""
    digest = hashlib.sha1("|".join(str(p) for p in key_parts).encode()).hexdigest()[:8].upper()
    return f"{code}-{digest}"


def _iso(dt: datetime | None) -> str | None:
    return dt.astimezone(timezone.utc).isoformat() if isinstance(dt, datetime) else dt


@dataclass
class Detection:
    id: str
    rule_id: str
    rule_name: str
    title: str
    severity: str
    mitre: list[str]
    description: str
    explanation: str
    cypher: str
    params: dict[str, Any]
    detected_at: datetime
    first_seen: datetime | None
    last_seen: datetime | None
    users: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    processes: list[str] = field(default_factory=list)
    event_ids: list[str] = field(default_factory=list)
    direct_evidence: list[str] = field(default_factory=list)
    inferred_evidence: list[str] = field(default_factory=list)
    enrichment_cypher: list[str] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    origin: str = "rule"

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"invalid severity {self.severity!r}")
        if self.origin != "rule":
            raise ValueError("Detections are rule-generated findings only")
        for name in ("users", "hosts", "ips", "domains", "processes", "event_ids"):
            setattr(self, name, sorted(dict.fromkeys(x for x in getattr(self, name) if x)))

    @property
    def severity_rank(self) -> int:
        return SEVERITY_RANK[self.severity]

    # ---- graph (de)serialisation -------------------------------------------------

    def to_graph_props(self) -> dict[str, Any]:
        """Flat properties for a :Detection node (maps become JSON strings)."""
        return {
            "id": self.id, "rule_id": self.rule_id, "rule_name": self.rule_name, "title": self.title,
            "severity": self.severity, "severity_rank": self.severity_rank, "mitre": self.mitre,
            "description": self.description, "explanation": self.explanation,
            "cypher": self.cypher, "params_json": json.dumps(self.params, default=str),
            "detected_at": _iso(self.detected_at), "first_seen": _iso(self.first_seen),
            "last_seen": _iso(self.last_seen),
            "users": self.users, "hosts": self.hosts, "ips": self.ips, "domains": self.domains,
            "processes": self.processes, "event_ids": self.event_ids,
            "direct_evidence": self.direct_evidence, "inferred_evidence": self.inferred_evidence,
            "enrichment_cypher": self.enrichment_cypher,
            "metrics_json": json.dumps(self.metrics, default=str), "origin": self.origin,
        }

    @classmethod
    def from_graph_props(cls, p: dict[str, Any]) -> "Detection":
        def dt(v: Any) -> datetime | None:
            if v is None or isinstance(v, datetime):
                return v
            return datetime.fromisoformat(v)

        return cls(
            id=p["id"], rule_id=p["rule_id"], rule_name=p["rule_name"], title=p["title"],
            severity=p["severity"], mitre=list(p.get("mitre") or []), description=p["description"],
            explanation=p["explanation"], cypher=p["cypher"], params=json.loads(p.get("params_json") or "{}"),
            detected_at=dt(p["detected_at"]), first_seen=dt(p.get("first_seen")), last_seen=dt(p.get("last_seen")),
            users=list(p.get("users") or []), hosts=list(p.get("hosts") or []), ips=list(p.get("ips") or []),
            domains=list(p.get("domains") or []), processes=list(p.get("processes") or []),
            event_ids=list(p.get("event_ids") or []),
            direct_evidence=list(p.get("direct_evidence") or []),
            inferred_evidence=list(p.get("inferred_evidence") or []),
            enrichment_cypher=list(p.get("enrichment_cypher") or []),
            metrics=json.loads(p.get("metrics_json") or "{}"), origin=p.get("origin", "rule"),
        )

    def to_json(self) -> str:
        d = asdict(self)
        return json.dumps(d, default=lambda o: _iso(o) if isinstance(o, datetime) else str(o), indent=2)
