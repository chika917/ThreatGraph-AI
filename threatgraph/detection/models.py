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
LINK_KINDS = ("observed", "inferred")
LINK_FIELDS = ("kind", "relation", "source_label", "source_key", "target_label", "target_key", "event_id", "basis")


def evidence_link(kind: str, relation: str, source: tuple[str, str], target: tuple[str, str],
                  event_id: str | None, basis: str) -> dict[str, Any]:
    """A rule-derived link between two entities that is NOT a stored graph relationship.

    ``observed``: a fact read from a logged event (e.g. a command line names a domain).
    ``inferred``: a conclusion the logs do not prove (e.g. a process *likely* opened a connection).
    The graph explorer draws these from the Detection node, never as relationships in the
    evidence graph, so inference can never be mistaken for a logged relationship.
    """
    if kind not in LINK_KINDS:
        raise ValueError(f"invalid evidence link kind {kind!r}")
    return {"kind": kind, "relation": relation, "source_label": source[0], "source_key": source[1],
            "target_label": target[0], "target_key": target[1], "event_id": event_id, "basis": basis}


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
    evidence_links: list[dict[str, Any]] = field(default_factory=list)
    origin: str = "rule"

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"invalid severity {self.severity!r}")
        if self.origin != "rule":
            raise ValueError("Detections are rule-generated findings only")
        for name in ("users", "hosts", "ips", "domains", "processes", "event_ids"):
            setattr(self, name, sorted(dict.fromkeys(x for x in getattr(self, name) if x)))
        seen, links = set(), []
        for link in self.evidence_links:
            if link.get("kind") not in LINK_KINDS or set(link) != set(LINK_FIELDS):
                raise ValueError(f"malformed evidence link {link!r}")
            sig = (link["kind"], link["relation"], link["source_key"], link["target_key"])
            if sig not in seen:
                seen.add(sig)
                links.append(link)
        self.evidence_links = links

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
            "metrics_json": json.dumps(self.metrics, default=str),
            "evidence_links_json": json.dumps(self.evidence_links, default=str), "origin": self.origin,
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
            metrics=json.loads(p.get("metrics_json") or "{}"),
            evidence_links=json.loads(p.get("evidence_links_json") or "[]"), origin=p.get("origin", "rule"),
        )

    def to_json(self) -> str:
        d = asdict(self)
        return json.dumps(d, default=lambda o: _iso(o) if isinstance(o, datetime) else str(o), indent=2)
