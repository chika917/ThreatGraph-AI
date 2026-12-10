"""Attack timeline: every event a detection cites, in time order, with its stage.

The timeline shows only events that detections cite as evidence (plus nothing
else), so every row is traceable to a confirmed finding. Repeated identical
activity (e.g. 77 beacon connections) can be grouped into one row that keeps
all member event IDs.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any, Iterable

from threatgraph.db.store import GraphStore
from threatgraph.detection.models import SEVERITY_RANK, Detection
from threatgraph.investigate import queries as Q
from threatgraph.investigate.graph import attack_start, node_id
from threatgraph.investigate.stages import STAGES, classify, order_stages

TYPE_LABELS = {
    "logon_success": "Logon success", "logon_failure": "Logon failure", "logoff": "Logoff",
    "special_privileges": "Admin privileges assigned", "process_create": "Process created",
    "network_connection": "Network connection", "dns_query": "DNS query",
}
CATEGORY_LABELS = {"auth": "Authentication", "process": "Process", "network": "Network", "dns": "DNS"}
_SEV_BY_RANK = {v: k for k, v in SEVERITY_RANK.items()}


@dataclass
class TimelineEvent:
    event_id: str
    ts: datetime
    category: str                      # auth | process | network | dns
    type: str
    summary: str
    stage: str
    source: str                        # where the activity came from
    destination: str                   # what it reached
    host: str | None = None
    user: str | None = None
    severity: str | None = None
    detections: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    entities: list[str] = field(default_factory=list)   # graph node ids touched by the event
    event_ids: list[str] = field(default_factory=list)  # == [event_id] unless grouped
    last_ts: datetime | None = None
    users: list[str] = field(default_factory=list)
    process_guid: str | None = None
    names: dict[str, str] = field(default_factory=dict)    # entity node id -> display name

    @property
    def count(self) -> int:
        return len(self.event_ids)

    @property
    def type_label(self) -> str:
        return TYPE_LABELS.get(self.type, self.type)

    @property
    def stage_label(self) -> str:
        return STAGES.get(self.stage, self.stage)


def _endpoints(r: dict[str, Any]) -> tuple[str, str]:
    src = r["source"]
    if src == "auth":
        return (r["src_ip"] or "local console"), (r["host"] or "?")
    if src == "process":
        return (r["parent"] or "?"), f"{r['process'] or '?'} on {r['host'] or '?'}"
    if src == "network":
        dst = f"{r['dst_ip']}:{r['dst_port']}" if r.get("dst_port") is not None else (r["dst_ip"] or "?")
        if r.get("dst_domains"):
            dst += f" ({', '.join(r['dst_domains'])})"
        return (r["host"] or r["src_ip"] or "?"), dst
    if src == "dns":
        return (r["host"] or r["src_ip"] or "?"), (r["query"] or "?")
    return "?", "?"


def load_timeline(store: GraphStore, detections: list[Detection]) -> list[TimelineEvent]:
    """All evidence events, oldest first, each classified into an attack stage."""
    start = attack_start(detections)
    known = {d.id for d in detections}
    out = []
    for r in store.query(Q.TIMELINE_EVENTS).rows:
        dets = sorted(d for d in r["dets"] if d in known)
        src, dst = _endpoints(r)
        names = {node_id(lab, k): name for lab, k, name in (
            ("Host", r["host"], r["host"]), ("User", r["user"], r["user"]), ("IP", r["src_ip"], r["src_ip"]),
            ("IP", r["dst_ip"], r["dst_ip"]), ("Domain", r["query"], r["query"]),
            ("Process", r["process_guid"], f"{r['process']} (created)"),
            ("Process", r["parent_guid"], f"{r['parent']} (parent)")) if k}
        entities = list(names)
        out.append(TimelineEvent(
            event_id=r["id"], ts=r["ts"], last_ts=r["ts"], category=r["source"], type=r["type"],
            summary=r["summary"] or "", stage=classify(r, r["rules"], start), source=src, destination=dst,
            host=r["host"], user=r["user"], users=[r["user"]] if r["user"] else [],
            severity=_SEV_BY_RANK.get(r["sev_rank"]), detections=dets, rules=sorted(r["rules"]),
            entities=entities, event_ids=[r["id"]], process_guid=r["process_guid"], names=names))
    return out


def stage_map(events: Iterable[TimelineEvent]) -> dict[str, tuple[str, datetime]]:
    """event_id -> (stage, timestamp). Pass UNGROUPED events so every timestamp is exact."""
    return {eid: (ev.stage, ev.ts) for ev in events for eid in ev.event_ids}


def group_repeats(events: list[TimelineEvent]) -> list[TimelineEvent]:
    """Collapse repeated identical activity into one row (process events are never grouped).

    Two events are 'identical' when stage, category, type, host, source, destination and
    citing detections all match; the users involved are kept as a list.
    """
    groups: dict[tuple, TimelineEvent] = {}
    order: list[tuple] = []
    for ev in events:
        if ev.category == "process":
            sig: tuple = ("single", ev.event_id)
        else:
            sig = (ev.stage, ev.category, ev.type, ev.host, ev.source, ev.destination, tuple(ev.detections))
        g = groups.get(sig)
        if g is None:
            groups[sig] = replace(ev, event_ids=list(ev.event_ids), users=list(ev.users),
                                  entities=list(ev.entities), names=dict(ev.names))
            order.append(sig)
            continue
        g.event_ids += ev.event_ids
        g.last_ts = max(g.last_ts or g.ts, ev.last_ts or ev.ts)
        g.users = sorted(set(g.users) | set(ev.users))
        g.entities = list(dict.fromkeys(g.entities + ev.entities))
        g.names.update(ev.names)
        if ev.severity and SEVERITY_RANK[ev.severity] > SEVERITY_RANK.get(g.severity or "", 0):
            g.severity = ev.severity
    out = []
    for sig in order:
        g = groups[sig]
        if g.count > 1:
            who = f" ({len(g.users)} accounts)" if len(g.users) > 1 else ""
            g.user = g.users[0] if len(g.users) == 1 else (f"{len(g.users)} accounts" if g.users else None)
            g.summary = f"{g.count} x {g.type_label}: {g.source} -> {g.destination}{who}"
        out.append(g)
    return sorted(out, key=lambda e: (e.ts, e.event_id))


def filter_events(events: list[TimelineEvent], *, severities: Iterable[str] | None = None,
                  categories: Iterable[str] | None = None, hosts: Iterable[str] | None = None,
                  start: datetime | None = None, end: datetime | None = None,
                  detection: str | None = None, entity: str | None = None) -> list[TimelineEvent]:
    """Filters combine with AND. ``None`` means 'no filter'; an empty list matches nothing.

    A grouped row matches the time range if any part of it overlaps the range.
    """
    sev = set(severities) if severities is not None else None
    cat = set(categories) if categories is not None else None
    hs = set(hosts) if hosts is not None else None
    out = []
    for ev in events:
        if sev is not None and (ev.severity or "") not in sev:
            continue
        if cat is not None and ev.category not in cat:
            continue
        if hs is not None and ev.host not in hs:
            continue
        if start is not None and (ev.last_ts or ev.ts) < start:
            continue
        if end is not None and ev.ts > end:
            continue
        if detection is not None and detection not in ev.detections:
            continue
        if entity is not None and entity not in ev.entities:
            continue
        out.append(ev)
    return out


def attack_window(events: list[TimelineEvent]) -> tuple[datetime, datetime] | None:
    attack = [e for e in events if e.stage != "context"]
    if not attack:
        return None
    return min(e.ts for e in attack), max(e.last_ts or e.ts for e in attack)


def stage_summary(events: list[TimelineEvent]) -> list[dict[str, Any]]:
    """One entry per stage, in the order the attack progressed."""
    acc: dict[str, dict[str, Any]] = {}
    for ev in events:
        s = acc.setdefault(ev.stage, {"stage": ev.stage, "label": ev.stage_label, "first": ev.ts,
                                      "last": ev.last_ts or ev.ts, "events": 0, "detections": set(),
                                      "hosts": set(), "severity": None})
        s["first"] = min(s["first"], ev.ts)
        s["last"] = max(s["last"], ev.last_ts or ev.ts)
        s["events"] += ev.count
        s["detections"] |= set(ev.detections)
        if ev.host:
            s["hosts"].add(ev.host)
        if ev.severity and SEVERITY_RANK[ev.severity] > SEVERITY_RANK.get(s["severity"] or "", 0):
            s["severity"] = ev.severity
    order = order_stages({k: v["first"] for k, v in acc.items()})
    return [dict(acc[k], detections=sorted(acc[k]["detections"]), hosts=sorted(acc[k]["hosts"])) for k in order]
