"""Validate what the model returned before anything is shown.

A cited reference is VALID only if it was in the evidence pack we supplied
AND it exists in Relate right now. Identifiers mentioned in free text (IPs,
host names, event-/finding-style IDs, domains, executables, account names)
and in each claim's ``entities`` list are matched against the graph; anything
unknown is flagged to the analyst as unverified.

A claim the model labelled "confirmed" that has no valid finding or event
reference is downgraded to "unsupported": it is never displayed as confirmed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from threatgraph.ai.evidence import EvidencePack
from threatgraph.ai.schemas import CLAIM_KINDS, PRIORITIES
from threatgraph.db.store import GraphStore

EXISTS = """
UNWIND $ids AS id
OPTIONAL MATCH (e:Event {id: id})
OPTIONAL MATCH (d:Detection {id: id})
RETURN id, e IS NOT NULL AS is_event, d IS NOT NULL AS is_finding
"""

_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EVENT = re.compile(r"\b(?:AUTH|PROC|NET|DNS)-H?[0-9A-F]{6,}\b")
_FINDING = re.compile(r"\b(?:BRUTE|LATERAL|PROCCHAIN|BEACON|EXFIL|BLAST)-[0-9A-F]{8}\b")
_HOST = re.compile(r"\b[A-Z]{2,5}-\d{2,3}\b")
_EXE = re.compile(r"\b[\w.-]+\.exe\b", re.IGNORECASE)
_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|co|us|uk|de|info|biz|xyz|local|corp|internal)\b",
                     re.IGNORECASE)
_ACCOUNT = re.compile(r"\b(?:adm|svc|admin)-[a-z0-9]+\b", re.IGNORECASE)


@dataclass
class Ref:
    kind: str           # finding | event | entity
    id: str
    valid: bool
    label: str = ""     # entity label (User/Host/...) when known
    reason: str = ""


@dataclass
class VClaim:
    kind: str                               # confirmed | inferred | hypothesis | unsupported
    text: str
    refs: list[Ref] = field(default_factory=list)
    entities: list[Ref] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    original_kind: str | None = None        # set when the app changed the model's label
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def valid_refs(self) -> list[Ref]:
        return [r for r in self.refs if r.valid]


@dataclass
class VRec:
    text: str
    priority: str
    risk_warning: str
    refs: list[Ref] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class Validator:
    def __init__(self, store: GraphStore, pack: EvidencePack):
        self.store, self.pack = store, pack
        self._exists: dict[str, tuple[bool, bool]] = {}
        self.lookup: dict[str, tuple[str, str]] = {}
        for label, keys in pack.entities.items():
            for k in keys:
                self.lookup.setdefault(k.lower(), (label, k))

    # ---- existence in Relate, batched -------------------------------------------
    def prefetch(self, ids: Iterable[str]) -> None:
        todo = sorted({i for i in ids if isinstance(i, str) and i and i not in self._exists})
        if todo:
            for r in self.store.query(EXISTS, {"ids": todo}).rows:
                self._exists[r["id"]] = (bool(r["is_event"]), bool(r["is_finding"]))

    def finding(self, fid: str) -> Ref:
        is_event, is_finding = self._exists.get(fid, (False, False))
        if fid not in self.pack.finding_ids:
            return Ref("finding", fid, False, reason="not in the evidence supplied")
        if not is_finding:
            return Ref("finding", fid, False, reason="not found in the graph")
        return Ref("finding", fid, True)

    def event(self, eid: str) -> Ref:
        is_event, _ = self._exists.get(eid, (False, False))
        if eid not in self.pack.event_ids:
            return Ref("event", eid, False, reason="not in the evidence supplied")
        if not is_event:
            return Ref("event", eid, False, reason="not found in the graph")
        return Ref("event", eid, True)

    def entity(self, name: str) -> Ref:
        hit = self.lookup.get(name.strip().lower())
        if hit:
            return Ref("entity", hit[1], True, label=hit[0])
        return Ref("entity", name, False, reason="not found in the graph")

    # ---- free-text identifier scan ------------------------------------------------
    def unverified_in_text(self, text: str) -> list[str]:
        bad = []
        for m in _EVENT.findall(text):
            if not self.event(m).valid:
                bad.append(m)
        for m in _FINDING.findall(text):
            if not self.finding(m).valid:
                bad.append(m)
        for rx in (_IP, _HOST, _EXE, _DOMAIN, _ACCOUNT):
            for m in rx.findall(text):
                if m.lower() not in self.lookup:
                    bad.append(m)
        return sorted(set(bad))

    def ids_in(self, *texts: str) -> set[str]:
        out: set[str] = set()
        for t in texts:
            out.update(_EVENT.findall(t or ""))
            out.update(_FINDING.findall(t or ""))
        return out

    # ---- claims / recommendations ---------------------------------------------------
    def claim(self, c: dict[str, Any], extra: dict[str, Any] | None = None) -> VClaim:
        kind = c.get("kind") if c.get("kind") in CLAIM_KINDS else "hypothesis"
        text = str(c.get("text") or "")
        refs = [self.finding(f) for f in dict.fromkeys(c.get("finding_ids") or [])] + \
               [self.event(e) for e in dict.fromkeys(c.get("event_ids") or [])]
        ents = [self.entity(n) for n in dict.fromkeys(c.get("entities") or []) if str(n).strip()]
        v = VClaim(kind=kind, text=text, refs=refs, entities=ents, extra=extra or {})
        for r in refs:
            if not r.valid:
                v.warnings.append(f"Reference {r.id} removed: {r.reason}.")
        for e in ents:
            if not e.valid:
                v.warnings.append(f"'{e.id}' is not an entity in the graph.")
        already = {e.id for e in ents if not e.valid} | {r.id for r in refs if not r.valid}
        unverified = [u for u in self.unverified_in_text(text) if u not in already]
        if unverified:
            v.warnings.append("Unverified identifier(s) in text: " + ", ".join(unverified))
        if kind == "confirmed" and not v.valid_refs:
            v.original_kind, v.kind = kind, "unsupported"
            v.warnings.append("Labelled confirmed but cites no valid evidence: shown as unsupported.")
        return v

    def rec(self, r: dict[str, Any]) -> VRec:
        refs = [self.finding(f) for f in dict.fromkeys(r.get("rationale_finding_ids") or [])]
        text = str(r.get("text") or "")
        v = VRec(text=text, priority=r.get("priority") if r.get("priority") in PRIORITIES else "normal",
                 risk_warning=str(r.get("risk_warning") or "").strip(), refs=refs)
        for x in refs:
            if not x.valid:
                v.warnings.append(f"Reference {x.id} removed: {x.reason}.")
        unverified = self.unverified_in_text(text)
        if unverified:
            v.warnings.append("Unverified identifier(s) in text: " + ", ".join(unverified))
        return v


def collect_ids(obj: Any) -> set[str]:
    """Every finding/event ID cited anywhere in a structured answer (for one batched existence query)."""
    out: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("finding_ids", "event_ids", "rationale_finding_ids") and isinstance(v, list):
                out.update(x for x in v if isinstance(x, str))
            elif k == "finding_id" and isinstance(v, str):
                out.add(v)
            else:
                out |= collect_ids(v)
    elif isinstance(obj, list):
        for v in obj:
            out |= collect_ids(v)
    elif isinstance(obj, str):
        out.update(_EVENT.findall(obj))
        out.update(_FINDING.findall(obj))
    return out
