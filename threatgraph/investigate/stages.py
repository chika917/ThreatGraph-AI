"""Map evidence events to attack stages.

A stage is a PRESENTATION label for an event that a detection already cites;
it never creates or upgrades a finding. The mapping is fixed and auditable:

  * the stage comes from the rule that cited the event (each rule targets one
    tactic), refined only by fields in the event itself (e.g. a process event
    cited by the process-chain rule whose command line is an LSASS dump is
    "Credential access", the document application is "Initial access");
  * when several rules cite one event, the most specific rule wins
    (RULE_PRIORITY); the blast-radius rule is the least specific.
  * events dated before the attack started (cited only as context, e.g.
    pre-existing sessions) are "Prior context".
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable

from threatgraph.detection.rules import ARCHIVERS, OFFICE_APPS, SuspiciousProcessChain

STAGES: dict[str, str] = {
    "context": "Prior context",
    "initial_access": "Initial access",
    "execution": "Execution",
    "c2": "Command & control",
    "credential_access": "Credential access",
    "lateral_movement": "Lateral movement",
    "collection": "Collection",
    "exfiltration": "Exfiltration",
    "post_compromise": "Post-compromise activity",
}
RULE_PRIORITY = ["TG-R3", "TG-R4", "TG-R1", "TG-R2", "TG-R5", "TG-R6"]
_LSASS = next(test for key, _, test in SuspiciousProcessChain.INDICATORS if key == "credential_dump")


def _basename(path: str | None) -> str:
    return (path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def classify(event: dict[str, Any], rule_ids: Iterable[str], attack_start: datetime | None) -> str:
    """Stage key for one evidence event.

    ``event`` needs ``ts``, ``source``, ``type`` and, for process events, ``image`` and
    ``command_line``. ``rule_ids`` are the rules whose detections cite it.
    """
    if attack_start is not None and event.get("ts") is not None and event["ts"] < attack_start:
        return "context"
    rules = [r for r in RULE_PRIORITY if r in set(rule_ids)]
    rule = rules[0] if rules else None
    src = event.get("source")
    if rule == "TG-R3":
        if src == "process" and _basename(event.get("image")) in OFFICE_APPS:
            return "initial_access"
        if src == "process" and _LSASS(event.get("command_line") or ""):
            return "credential_access"
        return "execution"
    if rule == "TG-R4":
        return "c2"
    if rule == "TG-R1":
        return "credential_access"
    if rule == "TG-R2":
        return "lateral_movement"
    if rule == "TG-R5":
        if src == "process" and _basename(event.get("image")) in ARCHIVERS:
            return "collection"
        return "exfiltration"
    if rule == "TG-R6":
        return "lateral_movement" if src == "auth" else "post_compromise"
    return "context"


def order_stages(first_seen: dict[str, datetime]) -> list[str]:
    """Stages in the order the attack actually progressed (by first event), context first."""
    keys = sorted((k for k in first_seen if k != "context"), key=lambda k: first_seen[k])
    return (["context"] if "context" in first_seen else []) + keys
