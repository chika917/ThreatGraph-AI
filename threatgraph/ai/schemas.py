"""JSON schemas for the assistant's structured output (Messages API ``output_config.format``).

Every statement is a *claim* tagged with what kind of statement it is and the
evidence it rests on, so the app can validate and label it:

  confirmed   stated directly by a confirmed finding or an observed log record
  inferred    a correlation the evidence supports but does not prove
  hypothesis  the assistant's own reasoning beyond the evidence
"""

from __future__ import annotations

CLAIM_KINDS = ("confirmed", "inferred", "hypothesis")
PRIORITIES = ("immediate", "high", "normal")


def _obj(props: dict, required: list[str] | None = None) -> dict:
    return {"type": "object", "properties": props, "required": required or list(props),
            "additionalProperties": False}


_STR_LIST = {"type": "array", "items": {"type": "string"}}

CLAIM = _obj({
    "kind": {"type": "string", "enum": list(CLAIM_KINDS)},
    "text": {"type": "string"},
    "finding_ids": _STR_LIST,
    "event_ids": _STR_LIST,
    "entities": _STR_LIST,
})

RECOMMENDATION = _obj({
    "text": {"type": "string"},
    "priority": {"type": "string", "enum": list(PRIORITIES)},
    "rationale_finding_ids": _STR_LIST,
    "risk_warning": {"type": "string"},
})

ANSWER_SCHEMA = _obj({
    "summary": {"type": "string"},
    "claims": {"type": "array", "items": CLAIM},
    "recommendations": {"type": "array", "items": RECOMMENDATION},
    "evidence_gaps": _STR_LIST,
    "suggested_questions": _STR_LIST,
    "suspicious_instructions_in_logs": _STR_LIST,
})

TIMELINE_ENTRY = _obj({
    "time": {"type": "string"},
    "stage": {"type": "string"},
    "description": {"type": "string"},
    "kind": {"type": "string", "enum": list(CLAIM_KINDS)},
    "finding_ids": _STR_LIST,
    "event_ids": _STR_LIST,
    "entities": _STR_LIST,
})

REPORT_SECTIONS = {
    "executive_summary": "Executive summary",
    "initial_access": "Initial access",
    "execution_persistence": "Execution and persistence",
    "credential_compromise": "Credential compromise",
    "lateral_movement": "Lateral movement",
    "collection_exfiltration": "Data collection and exfiltration",
    "uncertainties": "Inferred relationships and uncertainties",
}

REPORT_SCHEMA = _obj({
    "title": {"type": "string"},
    **{k: {"type": "array", "items": CLAIM} for k in REPORT_SECTIONS},
    "timeline": {"type": "array", "items": TIMELINE_ENTRY},
    "affected_users": _STR_LIST,
    "affected_hosts": _STR_LIST,
    "affected_ips": _STR_LIST,
    "finding_assessments": {"type": "array", "items": _obj({
        "finding_id": {"type": "string"}, "assessment": {"type": "string"}})},
    "containment": {"type": "array", "items": RECOMMENDATION},
    "follow_up": {"type": "array", "items": RECOMMENDATION},
    "suspicious_instructions_in_logs": _STR_LIST,
})
