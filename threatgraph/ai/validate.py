"""Validate what the model returned before anything is shown.

Rules (each one is tested):

* A cited finding/event ID is VALID only if it was in the evidence supplied
  to the model AND exists in Relate.
* A named entity (user, host, IP, domain, process) is VALID only if it exists
  in Relate AND appears in the evidence supplied - an identifier the model
  could not have read is treated as invented even if it happens to exist.
* Prose is scanned too: event/finding IDs, IPv4 addresses, host-style names,
  domains, executables, account names (by shape and by context such as
  "user X" / "account X" / "DOMAIN\\X") and timestamps. Nothing unknown is
  accepted silently: every one becomes a visible warning.
* Claim labels after validation:
    confirmed    - model said confirmed and EVERYTHING checked out
    unverified   - model said confirmed, has valid evidence, but something it
                   cites or names could not be verified ("partly verified")
    unsupported  - model said confirmed but no cited evidence is valid
    inferred / hypothesis - kept, with any problems shown as warnings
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

# ---- identifier shapes found in prose ------------------------------------------------
_EVENT = re.compile(r"\b(?:AUTH|PROC|NET|DNS)-H?[0-9A-F]{6,}\b")
_FINDING = re.compile(r"\b[A-Z]{3,12}-[0-9A-F]{8}\b")
_ID_LIKE = re.compile(r"\b[A-Z]{2,12}-H?[0-9A-F]{6,}\b")           # any event/finding-shaped token
_IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
_HOSTNAME = re.compile(r"\b[A-Z][A-Z0-9]{1,9}(?:-[A-Z0-9]{1,10})+\b")  # WS-014, DC-01, SQL-PROD-2
_EXE = re.compile(r"\b[\w.-]+\.exe\b", re.IGNORECASE)
_FILE_EXT = {"exe", "dll", "ps1", "psm1", "bat", "cmd", "vbs", "js", "hta", "lnk", "msi", "iso", "docm", "docx",
             "doc", "xlsm", "xlsx", "pptm", "pdf", "zip", "7z", "rar", "gz", "tar", "dmp", "txt", "log", "json",
             "jsonl", "csv", "xml", "html", "ini", "cfg", "tmp", "dat", "bin", "sys", "py"}
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})\b", re.IGNORECASE)
_ACCOUNT_SHAPE = re.compile(r"\b(?:adm|svc|admin|sa)[-_][a-z0-9._-]+\b", re.IGNORECASE)
_ACCOUNT_CONTEXT = re.compile(
    r"\b(?:user(?:name)?s?|accounts?|logged (?:on|in) as|logon as|signed in as|authenticated as|"
    r"identity|principal)\s+[`'\"]?([A-Za-z0-9][\w.$@-]{1,40})", re.IGNORECASE)
_DOMAIN_USER = re.compile(r"\b[A-Za-z0-9-]{2,30}\\([A-Za-z0-9._$-]{2,40})\b")
_HOST_CONTEXT = re.compile(
    r"\b(?:hosts?|servers?|workstations?|machines?|endpoints?|computers?|devices?|domain controller)\s+"
    r"[`'\"]?([A-Za-z0-9][\w.-]{1,40})", re.IGNORECASE)
_TIMESTAMP = re.compile(r"\b(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}(?::\d{2})?)\b")
_TIME = re.compile(r"(?<![\d:])(\d{2}:\d{2}(?::\d{2})?)(?![\d:])")
_NOT_ENTITY = {  # words that follow "user"/"host"/... in ordinary English
    "a", "an", "the", "this", "that", "these", "those", "their", "its", "his", "her", "our", "your", "of", "is",
    "was", "were", "are", "be", "been", "has", "had", "have", "with", "from", "to", "on", "in", "at", "for", "and",
    "or", "as", "by", "which", "who", "whose", "named", "called", "multiple", "several", "many", "some", "any",
    "all", "each", "other", "another", "one", "two", "three", "four", "five", "first", "second", "same",
    "compromised", "privileged", "affected", "targeted", "legitimate", "local", "remote", "admin", "accounts",
    "account", "activity", "access", "logons", "logon", "sessions", "session", "behaviour", "behavior", "names",
    "name", "itself", "level", "credentials", "password", "passwords", "list", "lists", "data", "traffic",
    "that's", "not", "no", "also", "then", "may", "might", "could", "would", "should", "can", "will", "it",
    "they", "them", "he", "she", "only", "still", "directly", "via", "into", "onto", "over", "under", "after",
    "before", "during", "while", "but", "if", "than", "there", "here", "where", "when", "isolation", "isolated",
    "user", "users", "username", "usernames", "takeover", "compromise", "lockout", "lockouts", "interaction", "training", "awareness", "policy", "policies",
    "management", "permissions", "privileges", "rights", "enumeration", "discovery", "creation", "membership",
    "groups", "group", "logs", "log", "details", "context", "reset", "resets", "hygiene", "review", "audit",
    "owner", "owners", "usage", "used", "using", "disabled", "enabled", "locked", "should", "must", "need",
    "needs", "control", "controls", "inventory", "status", "information", "authentication", "mfa", "auditing",
    "monitoring", "behaviour", "activity's", "involved", "listed", "mentioned", "above", "below", "shown",
}
_RULE_OR_TECHNIQUE = re.compile(r"^(?:TG-R\d+|TA?\d{4}(?:\.\d{3})?|CVE-\d{4}-\d+)$", re.IGNORECASE)


@dataclass
class Ref:
    kind: str           # finding | event | entity
    id: str
    valid: bool
    label: str = ""     # entity label (User/Host/...) when known
    reason: str = ""


@dataclass
class VClaim:
    kind: str                               # confirmed | unverified | unsupported | inferred | hypothesis
    text: str
    refs: list[Ref] = field(default_factory=list)
    entities: list[Ref] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    original_kind: str | None = None        # set when the app changed the model's label
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def valid_refs(self) -> list[Ref]:
        return [r for r in self.refs if r.valid]

    @property
    def flagged(self) -> bool:
        return bool(self.warnings)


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
        self.corpus = f"{pack.text}\n{pack.focus_text}"
        self.corpus_lower = self.corpus.lower()
        self.lookup: dict[str, tuple[str, str]] = {}
        for label, keys in pack.entities.items():
            for k in keys:
                self.lookup.setdefault(k.lower(), (label, k))
        self._supplied: dict[str, bool] = {}

    # ---- existence in Relate, batched -------------------------------------------
    def prefetch(self, ids: Iterable[str]) -> None:
        todo = sorted({i for i in ids if isinstance(i, str) and i and i not in self._exists})
        if todo:
            for r in self.store.query(EXISTS, {"ids": todo}).rows:
                self._exists[r["id"]] = (bool(r["is_event"]), bool(r["is_finding"]))

    def _in_relate(self, ident: str) -> tuple[bool, bool]:
        if ident not in self._exists:
            self.prefetch([ident])
        return self._exists.get(ident, (False, False))

    def finding(self, fid: str) -> Ref:
        if fid not in self.pack.finding_ids:
            return Ref("finding", fid, False, reason="not in the evidence supplied")
        if not self._in_relate(fid)[1]:
            return Ref("finding", fid, False, reason="not found in the graph")
        return Ref("finding", fid, True)

    def event(self, eid: str) -> Ref:
        if eid not in self.pack.event_ids:
            return Ref("event", eid, False, reason="not in the evidence supplied")
        if not self._in_relate(eid)[0]:
            return Ref("event", eid, False, reason="not found in the graph")
        return Ref("event", eid, True)

    def _supplied_to_model(self, name: str) -> bool:
        key = name.lower()
        if key not in self._supplied:
            self._supplied[key] = re.search(rf"(?<![\w.-]){re.escape(key)}(?![\w-])", self.corpus_lower) is not None
        return self._supplied[key]

    def entity(self, name: str) -> Ref:
        name = str(name).strip()
        hit = self.lookup.get(name.lower())
        if not hit:
            return Ref("entity", name, False, reason="not found in the graph")
        if not self._supplied_to_model(name):
            return Ref("entity", hit[1], False, label=hit[0], reason="exists in the graph but was not in the evidence "
                                                                     "supplied")
        return Ref("entity", hit[1], True, label=hit[0])

    # ---- prose scan ----------------------------------------------------------------
    def _id_ok(self, token: str) -> bool:
        return self.finding(token).valid or self.event(token).valid

    def _name_ok(self, token: str) -> bool:
        return self.entity(token.strip(".,;:()[]'\"`")).valid

    def unverified_in_text(self, text: str) -> list[str]:
        """Every identifier in ``text`` that cannot be verified against the evidence and the graph."""
        text = text or ""
        bad: set[str] = set()
        ids = set(_ID_LIKE.findall(text)) | set(_EVENT.findall(text)) | set(_FINDING.findall(text))
        bad |= {t for t in ids if not _RULE_OR_TECHNIQUE.match(t) and not self._id_ok(t)}
        for ip in _IP.findall(text):
            if not self._name_ok(ip):
                bad.add(ip)
        for h in _HOSTNAME.findall(text):
            if h in ids or _RULE_OR_TECHNIQUE.match(h) or not re.search(r"\d", h):
                continue
            if not self._name_ok(h):
                bad.add(h)
        for exe in _EXE.findall(text):
            if not self._name_ok(exe):
                bad.add(exe)
        for m in _DOMAIN.finditer(text):
            dom, tld = m.group(0), m.group(1).lower()
            if tld in _FILE_EXT or _EXE.fullmatch(dom) or _IP.fullmatch(dom) or re.fullmatch(r"[a-z]\.[a-z]", dom, re.I):
                continue
            if "." in dom and not self._name_ok(dom):
                bad.add(dom)
        for rx in (_ACCOUNT_SHAPE, _DOMAIN_USER, _ACCOUNT_CONTEXT, _HOST_CONTEXT):
            for m in rx.finditer(text):
                token = (m.group(1) if m.groups() else m.group(0)).strip(".,;:()[]'\"`")
                if not token or token.lower() in _NOT_ENTITY or _RULE_OR_TECHNIQUE.match(token):
                    continue
                if token in ids or _IP.fullmatch(token):
                    continue                      # judged above
                if rx is _HOST_CONTEXT and token.lower() not in self.lookup and not (
                        re.search(r"[\d-]", token) or (token.isupper() and len(token) > 2)):
                    continue                      # an ordinary word ("host firewall", "server logs")
                if not self._name_ok(token):
                    bad.add(token)
        for date, clock in _TIMESTAMP.findall(text):
            if f"{date} {clock}" not in self.corpus:
                bad.add(f"{date} {clock}")
        for clock in _TIME.findall(text):
            if clock not in self.corpus:
                bad.add(clock)
        return sorted(bad)

    def ids_in(self, *texts: str) -> set[str]:
        out: set[str] = set()
        for t in texts:
            out.update(_ID_LIKE.findall(t or ""))
        return out

    # ---- claims / recommendations ---------------------------------------------------
    def claim(self, c: dict[str, Any], extra: dict[str, Any] | None = None) -> VClaim:
        kind = c.get("kind") if c.get("kind") in CLAIM_KINDS else "hypothesis"
        text = str(c.get("text") or "")
        refs = [self.finding(str(f)) for f in dict.fromkeys(c.get("finding_ids") or [])] + \
               [self.event(str(e)) for e in dict.fromkeys(c.get("event_ids") or [])]
        ents = [self.entity(n) for n in dict.fromkeys(c.get("entities") or []) if str(n).strip()]
        v = VClaim(kind=kind, text=text, refs=refs, entities=ents, extra=extra or {})
        for r in refs:
            if not r.valid:
                v.warnings.append(f"Reference {r.id} rejected: {r.reason}.")
        for e in ents:
            if not e.valid:
                v.warnings.append(f"Entity '{e.id}' rejected: {e.reason}.")
        already = {e.id.lower() for e in ents if not e.valid} | {r.id.lower() for r in refs if not r.valid}
        unverified = [u for u in self.unverified_in_text(text) if u.lower() not in already]
        if unverified:
            v.warnings.append("Unverified identifier(s) in the text: " + ", ".join(unverified))
        if kind == "confirmed":
            if not v.valid_refs:
                v.original_kind, v.kind = kind, "unsupported"
                v.warnings.append("Labelled confirmed but cites no valid evidence: shown as UNSUPPORTED.")
            elif v.warnings:
                v.original_kind, v.kind = kind, "unverified"
                v.warnings.append("Labelled confirmed, but part of what it cites or names could not be verified: "
                                  "shown as PARTLY VERIFIED, not confirmed.")
        return v

    def rec(self, r: dict[str, Any]) -> VRec:
        refs = [self.finding(str(f)) for f in dict.fromkeys(r.get("rationale_finding_ids") or [])]
        text = str(r.get("text") or "")
        risk = str(r.get("risk_warning") or "").strip()
        v = VRec(text=text, priority=r.get("priority") if r.get("priority") in PRIORITIES else "normal",
                 risk_warning=risk, refs=refs)
        for x in refs:
            if not x.valid:
                v.warnings.append(f"Reference {x.id} rejected: {x.reason}.")
        unverified = self.unverified_in_text(f"{text}\n{risk}")
        if unverified:
            v.warnings.append("Unverified identifier(s) in the text: " + ", ".join(unverified))
        return v

    def free_text(self, items: Iterable[str]) -> list[tuple[str, list[str]]]:
        """Plain strings (evidence gaps, assessments): each with its unverified identifiers."""
        return [(s, self.unverified_in_text(s)) for s in items]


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
        out.update(_ID_LIKE.findall(obj))
    return out
