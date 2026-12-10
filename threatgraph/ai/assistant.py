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
    model: str                      # model that produced the answer
    elapsed_s: float
    usage: dict[str, int]
    fallback_used: bool
    evidence: dict[str, Any]
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    requested_model: str = ""
    fallbacks: list[dict[str, Any]] = field(default_factory=list)

    @property
    def fallback_note(self) -> str:
        """Plain-language account of a refusal fallback, or '' when none happened."""
        if not self.fallback_used:
            return ""
        parts = []
        for h in self.fallbacks or [{}]:
            src = h.get("from") or self.requested_model or "the requested model"
            dst = h.get("to") or self.model
            cat = h.get("category")
            parts.append(f"{src} declined this request" + (f" (refusal category: {cat})" if cat else "")
                         + f"; Anthropic's server-side fallback re-ran it on {dst}")
        return ("; ".join(parts) + ". The answer comes from the fallback model and was validated against the "
                "evidence in the same way.")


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


def _downgrade_notes(claims: list[VClaim]) -> list[str]:
    notes = []
    unsupported = sum(1 for c in claims if c.kind == "unsupported")
    unverified = sum(1 for c in claims if c.kind == "unverified")
    flagged = sum(1 for c in claims if c.kind in ("inferred", "hypothesis") and c.warnings)
    if unsupported:
        notes.append(f"{unsupported} statement(s) labelled confirmed cite no valid evidence: shown as UNSUPPORTED.")
    if unverified:
        notes.append(f"{unverified} statement(s) labelled confirmed cite or name something that could not be "
                     "verified: shown as PARTLY VERIFIED.")
    if flagged:
        notes.append(f"{flagged} inference(s)/hypothesis(es) mention identifiers that could not be verified.")
    return notes


def _system(pack: EvidencePack) -> list[dict]:
    # Stable instructions + stable evidence first, cached; the question goes in the user turn.
    return [{"type": "text", "text": prompts.SYSTEM},
            {"type": "text", "text": f"<evidence>\n{pack.text}\n</evidence>", "cache_control": {"type": "ephemeral"}}]


def _run_info(res: AIResult, pack: EvidencePack) -> RunInfo:
    return RunInfo(model=res.model, elapsed_s=res.elapsed_s, usage=res.usage, fallback_used=res.fallback_used,
                   evidence=dict(pack.stats, digest=pack.digest), requested_model=res.requested_model,
                   fallbacks=list(res.fallbacks))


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
    warnings += _downgrade_notes(claims)
    gaps = [str(x) for x in d.get("evidence_gaps") or []]
    for text, unknown in v.free_text(gaps):
        if unknown:
            warnings.append(f"An evidence-gap note mentions unverified identifier(s): {', '.join(unknown)}")
    if any(r.warnings for r in recs):
        warnings.append(f"{sum(1 for r in recs if r.warnings)} recommendation(s) mention references or identifiers "
                        "that could not be verified.")
    return Answer(question=question, summary=summary, claims=claims, recommendations=recs,
                  evidence_gaps=gaps,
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
    # Timeline entries: the description is the claim text; the time must also come from the evidence.
    timeline = []
    for raw in d.get("timeline") or []:
        when = str(raw.get("time") or "")
        entry = v.claim(dict(raw, text=f"{raw.get('description') or ''}"),
                        extra={"time": when, "stage": str(raw.get("stage") or "")})
        bad_time = v.unverified_in_text(when)
        if bad_time:
            entry.warnings.append(f"Timestamp not found in the evidence: {', '.join(bad_time)}")
            if entry.kind == "confirmed":
                entry.original_kind, entry.kind = "confirmed", "unverified"
        timeline.append(entry)
    affected = {k: [v.entity(x) for x in dict.fromkeys(d.get(f"affected_{k}") or [])]
                for k in ("users", "hosts", "ips")}
    assessments = [(v.finding(str(a.get("finding_id") or "")), str(a.get("assessment") or ""))
                   for a in d.get("finding_assessments") or []]
    warnings = []
    title = str(d.get("title") or "Incident report")
    bad_title = v.unverified_in_text(title)
    if bad_title:
        warnings.append(f"The title mentions unverified identifier(s): {', '.join(bad_title)}")
    for label, refs in affected.items():
        bad = [f"{r.id} ({r.reason})" for r in refs if not r.valid]
        if bad:
            warnings.append(f"Affected {label} rejected and removed: {', '.join(bad)}")
    for ref, text in assessments:
        if not ref.valid:
            warnings.append(f"Assessment for {ref.id} rejected: {ref.reason}.")
        unknown = v.unverified_in_text(text)
        if unknown:
            warnings.append(f"The assessment of {ref.id} mentions unverified identifier(s): {', '.join(unknown)}")
    missing = sorted(pack.finding_ids - {r.id for r, _ in assessments if r.valid})
    if missing:
        warnings.append(f"The report does not assess finding(s): {', '.join(missing)}")
    warnings += _downgrade_notes([c for cs in list(sections.values()) + [timeline] for c in cs])
    containment = [v.rec(r) for r in d.get("containment") or []]
    follow_up = [v.rec(r) for r in d.get("follow_up") or []]
    if any(r.warnings for r in containment + follow_up):
        warnings.append("Some recommendations mention references or identifiers that could not be verified.")
    return Report(title=title, sections=sections, timeline=timeline,
                  affected={k: [r for r in refs if r.valid] for k, refs in affected.items()},
                  assessments=[(r, a) for r, a in assessments if r.valid],
                  containment=containment, follow_up=follow_up,
                  suspicious_instructions=[str(x) for x in d.get("suspicious_instructions_in_logs") or []],
                  warnings=warnings, run=_run_info(res, pack))
