"""Run detection rules and persist their findings in the graph.

Findings are stored as (:Detection) nodes linked to the exact events and
entities they rest on:

    (:Detection)-[:EVIDENCE]->(:Event)
    (:Detection)-[:AFFECTS]->(:User|:Host|:IP)

Each run replaces the previous run's Detection nodes (rules are
deterministic, so IDs are stable across runs). Events and entities are
never modified by the engine.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from threatgraph.db.store import GraphStore
from threatgraph.detection.models import Detection
from threatgraph.detection.rules import Rule, RunContext, default_rules

log = logging.getLogger(__name__)

CLEAR_PREVIOUS = "MATCH (n) WHERE n:Detection OR n:DetectionRun DETACH DELETE n"
CREATE_DETECTIONS = "UNWIND $rows AS r CREATE (d:Detection) SET d = r"
LINK_EVIDENCE = """
UNWIND $rows AS r
MATCH (d:Detection {id: r.did})
MATCH (e:Event {id: r.eid})
MERGE (d)-[:EVIDENCE]->(e)"""
LINK_AFFECTS = {
    "User": "UNWIND $rows AS r MATCH (d:Detection {id: r.did}) MATCH (n:User {name: r.key}) MERGE (d)-[:AFFECTS]->(n)",
    "Host": "UNWIND $rows AS r MATCH (d:Detection {id: r.did}) MATCH (n:Host {name: r.key}) MERGE (d)-[:AFFECTS]->(n)",
    "IP": "UNWIND $rows AS r MATCH (d:Detection {id: r.did}) MATCH (n:IP {address: r.key}) MERGE (d)-[:AFFECTS]->(n)",
}
CREATE_RUN = "CREATE (r:DetectionRun) SET r = $props"
LOAD_DETECTIONS = "MATCH (d:Detection) RETURN d ORDER BY d.severity_rank DESC, d.first_seen"
LOAD_LAST_RUN = "MATCH (r:DetectionRun) RETURN r ORDER BY r.finished_at DESC LIMIT 1"


@dataclass
class RunResult:
    run_id: str
    started_at: datetime
    finished_at: datetime
    detections: list[Detection]
    errors: dict[str, str] = field(default_factory=dict)
    per_rule: dict[str, int] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.errors


def run_detections(store: GraphStore, rules: list[Rule] | None = None,
                   now: datetime | None = None) -> RunResult:
    """Evaluate every rule; one failing rule never prevents the others from running."""
    rules = rules if rules is not None else default_rules()
    started = now or datetime.now(timezone.utc)
    ctx = RunContext(detected_at=started)
    errors: dict[str, str] = {}
    per_rule: dict[str, int] = {}
    for rule in rules:
        try:
            found = rule.evaluate(store, ctx)
        except Exception as exc:  # noqa: BLE001 - isolate rule failures
            log.exception("Rule %s failed", rule.rule_id)
            errors[rule.rule_id] = f"{type(exc).__name__}: {exc}"
            found = []
        ctx.results[rule.rule_id] = found
        per_rule[rule.rule_id] = len(found)

    detections = sorted((d for ds in ctx.results.values() for d in ds),
                        key=lambda d: (-d.severity_rank, d.first_seen or started))
    result = RunResult(run_id=str(uuid.uuid4()), started_at=started,
                       finished_at=datetime.now(timezone.utc), detections=detections,
                       errors=errors, per_rule=per_rule)
    _store(store, result, rules)
    return result


def _store(store: GraphStore, result: RunResult, rules: list[Rule]) -> None:
    def work(run) -> None:
        run(CLEAR_PREVIOUS)
        if result.detections:
            run(CREATE_DETECTIONS, {"rows": [d.to_graph_props() for d in result.detections]})
            run(LINK_EVIDENCE, {"rows": [{"did": d.id, "eid": e} for d in result.detections for e in d.event_ids]})
            for label, attr in (("User", "users"), ("Host", "hosts"), ("IP", "ips")):
                rows = [{"did": d.id, "key": k} for d in result.detections for k in getattr(d, attr)]
                if rows:
                    run(LINK_AFFECTS[label], {"rows": rows})
        run(CREATE_RUN, {"props": {
            "id": result.run_id, "started_at": result.started_at.isoformat(),
            "finished_at": result.finished_at.isoformat(), "detection_count": len(result.detections),
            "rules": [r.rule_id for r in rules], "per_rule": [f"{k}={v}" for k, v in result.per_rule.items()],
            "errors": [f"{k}: {v}" for k, v in result.errors.items()],
        }})

    store.transaction(work)


def load_detections(store: GraphStore) -> list[Detection]:
    return [Detection.from_graph_props(r["d"]["properties"]) for r in store.query(LOAD_DETECTIONS).rows]


def last_run(store: GraphStore) -> dict[str, Any] | None:
    rows = store.query(LOAD_LAST_RUN).rows
    return rows[0]["r"]["properties"] if rows else None
