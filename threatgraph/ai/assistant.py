"""Evidence-grounded investigation: retrieve from Relate -> ask Claude -> validate -> display.

Nothing the model returns is shown until it has passed through ``Validator``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from threatgraph.ai import prompts
from threatgraph.ai.client import AIResult, call_structured
from threatgraph.ai.evidence import EvidencePack, build_evidence
from threatgraph.ai.schemas import ANSWER_SCHEMA, REPORT_SCHEMA, REPORT_SECTIONS
from threatgraph.ai.validate import Ref, Validator, VClaim, VRec, collect_ids
from threatgraph.config import Settings, load_settings
from threatgraph.db.store import GraphStore
from threatgraph.detection.models import Detection

SUGGESTED_QUESTIONS = [
    "What happened in this attack?",
    "How did the attacker gain initial access?",
    "Which accounts and systems were affected?",
    "How did the attacker move laterally?",
    "What evidence supports the exfiltration finding?",
    "Which findings are most urgent?",
    "What should the security team investigate next?",
]


@dataclass
class RunInfo:
    model: str
    elapsed_s: float
    usage: dict[str, int]
    fallback_used: bool
    evidence: dict[str, Any]
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class Answer:
    question: str
    summary: str
    claims: list[VClaim]
    recommendations: list[VRec]
    evidence_gaps: list[str]
    suggested_questions: list[str]
    suspicious_instructions: list[str]
    warnings: list[str]
    run: RunInfo

    @property
    def references(self) -> list[Ref]:
        seen, out = set(), []
        for c in self.claims:
            for r in c.valid_refs:
                if r.id not in seen:
                    seen.add(r.id)
                    out.append(r)
        return out


@dataclass
class Report:
    title: str
    sections: dict[str, list[VClaim]]
    timeline: list[VClaim]                  # extra: time, stage
    affected: dict[str, list[Ref]]          # users / hosts / ips
    assessments: list[tuple[Ref, str]]
    containment: list[VRec]
    follow_up: list[VRec]
    suspicious_instructions: list[str]
    warnings: list[str]
    run: RunInfo


def _system(pack: EvidencePack) -> list[dict]:
    # Stable instructions + stable evidence first, cached; the question goes in the user turn.
    return [{"type": "text", "text": prompts.SYSTEM},
            {"type": "text", "text": f"<evidence>\n{pack.text}\n</evidence>", "cache_control": {"type": "ephemeral"}}]


def _run_info(res: AIResult, pack: EvidencePack) -> RunInfo:
    return RunInfo(model=res.model, elapsed_s=res.elapsed_s, usage=res.usage, fallback_used=res.fallback_used,
                   evidence=dict(pack.stats, digest=pack.digest))


def ask(store: GraphStore, question: str, *, history: list[dict] | None = None,
        detections: list[Detection] | None = None, focus_detection: str | None = None,
        settings: Settings | None = None) -> Answer:
    question = question.strip()
    if not question:
        raise ValueError("Ask a question first.")
    settings = settings or load_settings()
    pack = build_evidence(store, question, detections, focus_detection)
    res = call_structured(settings, system=_system(pack),
                          user=prompts.question_message(question, pack.focus_text, history or []),
                          schema=ANSWER_SCHEMA, effort="medium", max_tokens=16000)
    return validate_answer(store, pack, question, res)


def validate_answer(store: GraphStore, pack: EvidencePack, question: str, res: AIResult) -> Answer:
    d = res.data
    v = Validator(store, pack)
    v.prefetch(collect_ids(d))
    claims = [v.claim(c) for c in d.get("claims") or []]
    recs = [v.rec(r) for r in d.get("recommendations") or []]
    summary = str(d.get("summary") or "")
    warnings = []
    bad = v.unverified_in_text(summary)
    if bad:
        warnings.append("The summary mentions identifier(s) not found in the evidence: " + ", ".join(bad))
    downgraded = sum(1 for c in claims if c.kind == "unsupported")
    if downgraded:
        warnings.append(f"{downgraded} claim(s) labelled confirmed had no valid evidence and are shown as unsupported.")
    return Answer(question=question, summary=summary, claims=claims, recommendations=recs,
                  evidence_gaps=[str(x) for x in d.get("evidence_gaps") or []],
                  suggested_questions=[str(x) for x in d.get("suggested_questions") or []][:4],
                  suspicious_instructions=[str(x) for x in d.get("suspicious_instructions_in_logs") or []],
                  warnings=warnings, run=_run_info(res, pack))


def generate_report(store: GraphStore, *, detections: list[Detection] | None = None,
                    settings: Settings | None = None) -> Report:
    settings = settings or load_settings()
    pack = build_evidence(store, "", detections)
    if not pack.finding_ids:
        raise ValueError("There are no confirmed findings to report on.")
    res = call_structured(settings, system=_system(pack), user=prompts.REPORT_INSTRUCTIONS, schema=REPORT_SCHEMA,
                          effort="high", max_tokens=32000)
    return validate_report(store, pack, res)


def validate_report(store: GraphStore, pack: EvidencePack, res: AIResult) -> Report:
    d = res.data
    v = Validator(store, pack)
    v.prefetch(collect_ids(d))
    sections = {k: [v.claim(c) for c in d.get(k) or []] for k in REPORT_SECTIONS}
    timeline = [v.claim(t, extra={"time": str(t.get("time") or ""), "stage": str(t.get("stage") or "")})
                for t in d.get("timeline") or []]
    for t, raw in zip(timeline, d.get("timeline") or []):
        t.text = str(raw.get("description") or "")
    affected = {k: [v.entity(x) for x in dict.fromkeys(d.get(f"affected_{k}") or [])]
                for k in ("users", "hosts", "ips")}
    assessments = [(v.finding(str(a.get("finding_id") or "")), str(a.get("assessment") or ""))
                   for a in d.get("finding_assessments") or []]
    warnings = []
    for label, refs in affected.items():
        bad = [r.id for r in refs if not r.valid]
        if bad:
            warnings.append(f"Affected {label} not found in the graph and removed: {', '.join(bad)}")
    missing = sorted(pack.finding_ids - {r.id for r, _ in assessments if r.valid})
    if missing:
        warnings.append(f"The report does not assess finding(s): {', '.join(missing)}")
    n = sum(1 for cs in list(sections.values()) + [timeline] for c in cs if c.kind == "unsupported")
    if n:
        warnings.append(f"{n} statement(s) labelled confirmed had no valid evidence and are shown as unsupported.")
    return Report(title=str(d.get("title") or "Incident report"), sections=sections, timeline=timeline,
                  affected={k: [r for r in refs if r.valid] for k, refs in affected.items()},
                  assessments=[(r, a) for r, a in assessments if r.valid],
                  containment=[v.rec(r) for r in d.get("containment") or []],
                  follow_up=[v.rec(r) for r in d.get("follow_up") or []],
                  suspicious_instructions=[str(x) for x in d.get("suspicious_instructions_in_logs") or []],
                  warnings=warnings, run=_run_info(res, pack))
