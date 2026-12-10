"""Graph views for the explorer, assembled from Relate queries.

Three kinds of edge can appear, and they are never conflated:

  stored + observed    a relationship that exists in Relate, derived from logged events
                       (SPAWNED, CONNECTED_TO, LOGGED_INTO ...). ``event_ids`` lists the
                       cited evidence events supporting it.
  virtual + observed   a fact a rule read from a logged event that has no relationship
                       type of its own (a command line that names a domain).
  virtual + inferred   a rule's conclusion that the logs do not prove (a process *likely*
                       opened a connection). Drawn dashed; never written to the graph.

The attack path is the set of stored relationships supported by evidence events
dated at or after the start of the attack, plus the rules' evidence links.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from threatgraph.db.store import GraphStore
from threatgraph.detection.models import SEVERITY_RANK, Detection
from threatgraph.investigate import queries as Q

NODE_KINDS = ("User", "Host", "IP", "Domain", "Process", "Event", "Detection")
_SEV_BY_RANK = {v: k for k, v in SEVERITY_RANK.items()}


def node_id(label: str, key: str) -> str:
    return f"{label}:{key}"


def split_id(nid: str) -> tuple[str, str]:
    label, _, key = nid.partition(":")
    if label not in Q.NODE_KEYS or not key:
        raise ValueError(f"invalid node id {nid!r}")
    return label, key


def _display(label: str, key: str, props: dict[str, Any]) -> str:
    if label == "Process":
        return props.get("name") or key
    return key


def _scalar_props(props: dict[str, Any]) -> dict[str, Any]:
    """Relationship properties without the (long) event-id lists."""
    out = {k: v for k, v in props.items() if k != "event_ids"}
    if "event_ids" in props:
        out["derived_from_events"] = len(props["event_ids"])
    return out


@dataclass
class GNode:
    id: str
    kind: str
    key: str
    name: str
    props: dict[str, Any] = field(default_factory=dict)
    detections: list[str] = field(default_factory=list)
    severity: str | None = None
    attack: bool = False
    stage: str | None = None
    stage_ts: datetime | None = None

    @property
    def suspicious(self) -> bool:
        return bool(self.detections)


@dataclass
class GEdge:
    id: str
    source: str
    target: str
    type: str
    evidence: str = "observed"          # observed | inferred
    stored: bool = True                 # exists as a relationship in Relate
    props: dict[str, Any] = field(default_factory=dict)
    event_ids: list[str] = field(default_factory=list)
    detections: list[str] = field(default_factory=list)
    attack: bool = False
    basis: str | None = None


@dataclass
class GraphView:
    nodes: dict[str, GNode] = field(default_factory=dict)
    edges: dict[str, GEdge] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    queries: int = 0
    elapsed_ms: float = 0.0

    # ---- building ---------------------------------------------------------------
    def add_node(self, label: str, key: str, props: dict[str, Any] | None = None) -> GNode:
        nid = node_id(label, key)
        node = self.nodes.get(nid)
        if node is None:
            node = GNode(id=nid, kind=label, key=key, name=_display(label, key, props or {}), props=dict(props or {}))
            self.nodes[nid] = node
        return node

    def add_edge(self, edge: GEdge) -> GEdge:
        cur = self.edges.get(edge.id)
        if cur is None:
            self.edges[edge.id] = edge
            return edge
        cur.event_ids = sorted(set(cur.event_ids) | set(edge.event_ids))
        cur.detections = sorted(set(cur.detections) | set(edge.detections))
        cur.attack = cur.attack or edge.attack
        return cur

    def mark_stage(self, nid: str, stage: str | None, ts: datetime | None) -> None:
        node = self.nodes.get(nid)
        if node and stage and stage != "context" and ts and (node.stage_ts is None or ts < node.stage_ts):
            node.stage, node.stage_ts = stage, ts

    # ---- reading ----------------------------------------------------------------
    def edges_of(self, nid: str) -> list[GEdge]:
        return [e for e in self.edges.values() if nid in (e.source, e.target)]

    def signature(self) -> str:
        """Changes whenever anything that is drawn changes (used to avoid redrawing on reruns)."""
        body = json.dumps([sorted((n.id, n.severity or "", n.attack) for n in self.nodes.values()),
                           sorted((e.id, e.evidence, e.attack) for e in self.edges.values())])
        return hashlib.sha1(body.encode()).hexdigest()[:16]

    def without_isolated(self, keep: set[str] = frozenset()) -> "GraphView":
        linked = {e.source for e in self.edges.values()} | {e.target for e in self.edges.values()}
        self.nodes = {k: v for k, v in self.nodes.items() if k in linked or k in keep}
        return self

    def compact(self) -> "GraphView":
        """Hide EXECUTED / RAN_ON edges that the SPAWNED chain already implies.

        A child process's ``user -EXECUTED-> child`` (or ``child -RAN_ON-> host``) edge is
        dropped only when its parent process in view has the very same edge to the same
        user (host). Nothing that differs - e.g. a different account - is ever hidden.
        """
        parent_of = {e.target: e.source for e in self.edges.values() if e.type == "SPAWNED"}
        has = {(e.type, e.source, e.target) for e in self.edges.values()}
        drop = set()
        for e in self.edges.values():
            if e.type == "EXECUTED" and e.target in parent_of and ("EXECUTED", e.source, parent_of[e.target]) in has:
                drop.add(e.id)
            if e.type == "RAN_ON" and e.source in parent_of and ("RAN_ON", parent_of[e.source], e.target) in has:
                drop.add(e.id)
        out = GraphView(nodes=dict(self.nodes), edges={k: v for k, v in self.edges.items() if k not in drop},
                        notes=list(self.notes), queries=self.queries, elapsed_ms=self.elapsed_ms)
        return out


# =========================================================================== builders

class _Timer:
    def __init__(self, view: GraphView):
        self.view, self.t0 = view, time.perf_counter()

    def q(self, store: GraphStore, cypher: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        self.view.queries += 1
        return store.query(cypher, params or {}).rows

    def done(self) -> GraphView:
        self.view.elapsed_ms = (time.perf_counter() - self.t0) * 1000
        return self.view


def _edge_id(type_: str, a: str, b: str) -> str:
    return f"{type_}|{a}|{b}"


def attack_start(detections: list[Detection]) -> datetime | None:
    firsts = [d.first_seen for d in detections if d.first_seen]
    return min(firsts) if firsts else None


def _add_evidenced_edges(t: _Timer, store: GraphStore, view: GraphView, det_ids: list[str],
                         start: datetime | None, stage_of: dict[str, tuple[str, datetime]]) -> None:
    for r in t.q(store, Q.EVIDENCED_EDGES, {"detections": det_ids}):
        a = view.add_node(r["a_label"], r["a_key"], r["a_props"])
        b = view.add_node(r["b_label"], r["b_key"], r["b_props"])
        in_attack = start is None or r["last_cited"] >= start
        edge = view.add_edge(GEdge(
            id=_edge_id(r["type"], a.id, b.id), source=a.id, target=b.id, type=r["type"],
            props=_scalar_props(r["r_props"]), event_ids=sorted(r["eids"]), detections=sorted(r["dets"]),
            attack=in_attack))
        if in_attack:
            a.attack = b.attack = True
            # The node's stage is that of its chronologically earliest attack-stage evidence event.
            staged = [stage_of[e] for e in r["eids"] if e in stage_of and stage_of[e][0] != "context"]
            if staged:
                stage, ts = min(staged, key=lambda s: s[1])
                for nid in (a.id, b.id):
                    view.mark_stage(nid, stage, ts)


def _add_evidence_links(t: _Timer, store: GraphStore, view: GraphView, dets: list[Detection],
                        include_inferred: bool) -> None:
    links = [(d, l) for d in dets for l in d.evidence_links if include_inferred or l["kind"] == "observed"]
    # Fetch endpoint nodes that are not in the view yet, by label, through the unique-key index.
    wanted: dict[str, set[str]] = {}
    for _, l in links:
        for lab, key in ((l["source_label"], l["source_key"]), (l["target_label"], l["target_key"])):
            if node_id(lab, key) not in view.nodes:
                wanted.setdefault(lab, set()).add(key)
    found: dict[str, dict[str, Any]] = {}
    for lab, keys in wanted.items():
        for r in t.q(store, Q.nodes_by_key(lab), {"keys": sorted(keys)}):
            found[node_id(lab, r["key"])] = r["props"]
    for d, l in links:
        src, tgt = node_id(l["source_label"], l["source_key"]), node_id(l["target_label"], l["target_key"])
        for nid, (lab, key) in ((src, (l["source_label"], l["source_key"])), (tgt, (l["target_label"], l["target_key"]))):
            if nid not in view.nodes:
                if nid not in found:
                    view.notes.append(f"{d.id}: {l['relation']} endpoint {nid} is not in the graph; link not drawn.")
                    break
                view.add_node(lab, key, found[nid])
        else:
            view.add_edge(GEdge(
                id=_edge_id(l["relation"], src, tgt), source=src, target=tgt, type=l["relation"],
                evidence=l["kind"], stored=False, event_ids=[l["event_id"]] if l["event_id"] else [],
                detections=[d.id], attack=True, basis=l["basis"]))
            view.nodes[src].attack = view.nodes[tgt].attack = True


def _annotate_detections(t: _Timer, store: GraphStore, view: GraphView, severity_of: dict[str, str]) -> None:
    by_label: dict[str, list[GNode]] = {}
    for n in view.nodes.values():
        if n.kind != "Detection":
            by_label.setdefault(n.kind, []).append(n)
    for label, nodes in by_label.items():
        rows = t.q(store, Q.node_detections(label), {"keys": [n.key for n in nodes]})
        dets = {r["key"]: sorted(set(r["dets"])) for r in rows}
        for n in nodes:
            n.detections = [d for d in dets.get(n.key, []) if d in severity_of]
            ranks = [SEVERITY_RANK[severity_of[d]] for d in n.detections]
            n.severity = _SEV_BY_RANK[max(ranks)] if ranks else None
    for n in view.nodes.values():
        if n.kind == "Detection":
            n.detections = [n.key]
            n.severity = severity_of.get(n.key)


def _add_events(t: _Timer, store: GraphStore, view: GraphView, per_edge: int) -> None:
    """Add the evidence events behind the edges in view (first/last few per edge)."""
    cited = sorted({e for edge in view.edges.values() for e in edge.event_ids})
    if not cited:
        return
    when = {r["id"]: r for r in t.q(store, Q.EVENTS_BY_ID, {"ids": cited})}
    chosen: set[str] = set()
    for edge in view.edges.values():
        evs = sorted((e for e in edge.event_ids if e in when), key=lambda e: when[e]["ts"])
        pick = evs if len(evs) <= per_edge else evs[:per_edge - 1] + evs[-1:]
        chosen.update(pick)
        if len(evs) > len(pick):
            view.notes.append(f"{edge.type} {view.nodes[edge.source].name} -> {view.nodes[edge.target].name}: "
                              f"showing {len(pick)} of {len(evs)} supporting events.")
    for eid in sorted(chosen):
        r = when[eid]
        view.add_node("Event", eid, {k: r[k] for k in ("ts", "source", "type", "summary") if r.get(k) is not None})
    for r in t.q(store, Q.EVENT_LINKS, {"ids": sorted(chosen)}):
        target = node_id(r["label"], r["key"])
        if target in view.nodes:
            ev = node_id("Event", r["event_id"])
            view.add_edge(GEdge(id=_edge_id(r["link"], ev, target), source=ev, target=target, type=r["link"],
                                event_ids=[r["event_id"]], attack=view.nodes[target].attack))
            view.nodes[ev].attack = view.nodes[ev].attack or view.nodes[target].attack


def _add_detection_nodes(t: _Timer, store: GraphStore, view: GraphView, dets: list[Detection]) -> None:
    for d in dets:
        n = view.add_node("Detection", d.id, {"title": d.title, "rule": d.rule_id, "severity": d.severity})
        n.name = d.id
    for r in t.q(store, Q.AFFECTED_BY, {"detections": [d.id for d in dets]}):
        target = node_id(r["label"], r["key"])
        if target in view.nodes:
            src = node_id("Detection", r["detection"])
            view.add_edge(GEdge(id=_edge_id("AFFECTS", src, target), source=src, target=target, type="AFFECTS",
                                detections=[r["detection"]]))
    for d in dets:
        for eid in d.event_ids:
            ev = node_id("Event", eid)
            if ev in view.nodes:
                src = node_id("Detection", d.id)
                view.add_edge(GEdge(id=_edge_id("EVIDENCE", src, ev), source=src, target=ev, type="EVIDENCE",
                                    event_ids=[eid], detections=[d.id], attack=True))


def _add_neighbours(t: _Timer, store: GraphStore, view: GraphView, nid: str, limit: int) -> int:
    """Add entity neighbours of one node; returns how many relationships exist in total."""
    label, key = split_id(nid)
    if label == "Event":
        for r in t.q(store, Q.EVENT_LINKS, {"ids": [key]}):
            m = view.add_node(r["label"], r["key"], r["props"])
            view.add_edge(GEdge(id=_edge_id(r["link"], nid, m.id), source=nid, target=m.id, type=r["link"],
                                event_ids=[key]))
        return len(view.edges_of(nid))
    if label == "Detection":
        for r in t.q(store, Q.AFFECTED_BY, {"detections": [key]}):
            m = view.add_node(r["label"], r["key"], r["props"])
            view.add_edge(GEdge(id=_edge_id("AFFECTS", nid, m.id), source=nid, target=m.id, type="AFFECTS",
                                detections=[key]))
        return len(view.edges_of(nid))
    total = t.q(store, Q.degree(label), {"key": key})[0]["n"]
    half = max(limit // 2, 1)
    for direction in ("out", "in"):
        for r in t.q(store, Q.neighbours(label, direction), {"key": key, "limit": half}):
            m = view.add_node(r["m_label"], r["m_key"], r["m_props"])
            a, b = (nid, m.id) if direction == "out" else (m.id, nid)
            view.add_edge(GEdge(id=_edge_id(r["type"], a, b), source=a, target=b, type=r["type"],
                                props=_scalar_props(r["r_props"])))
    shown = len([e for e in view.edges_of(nid) if e.stored])
    if total > shown:
        view.notes.append(f"{view.nodes[nid].name}: showing {shown} of {total} relationships (most recent first).")
    return total


def build_view(store: GraphStore, detections: list[Detection], *, mode: str = "attack",
               detection_id: str | None = None, focus: str | None = None, expanded: tuple[str, ...] = (),
               include_inferred: bool = True, include_events: bool = False, include_detection_nodes: bool = False,
               include_context: bool = False, stage_of: dict[str, tuple[str, datetime]] | None = None,
               neighbour_limit: int = 20, events_per_edge: int = 2, max_nodes: int = 160) -> GraphView:
    """Build one explorer view.

    mode ``attack``     the evidence-backed attack path (all detections), isolated by default;
         ``detection``  everything one detection rests on, including pre-attack context;
         ``entity``     the neighbourhood of ``focus``.
    ``expanded`` node ids are opened (neighbours added) on top of any mode.
    """
    view = GraphView()
    t = _Timer(view)
    severity_of = {d.id: d.severity for d in detections}
    stage_of = stage_of or {}
    start = attack_start(detections)

    if mode == "attack":
        scope = detections
        _add_evidenced_edges(t, store, view, [d.id for d in scope], start, stage_of)
        view.edges = {k: e for k, e in view.edges.items() if e.attack}
        view.without_isolated()
    elif mode == "detection":
        scope = [d for d in detections if d.id == detection_id]
        if not scope:
            raise ValueError(f"unknown detection {detection_id!r}")
        _add_evidenced_edges(t, store, view, [detection_id], start, stage_of)
        for r in t.q(store, Q.AFFECTED_BY, {"detections": [detection_id]}):
            view.add_node(r["label"], r["key"], r["props"])
    elif mode == "entity":
        if not focus:
            raise ValueError("entity mode needs a focus node")
        scope = []
        label, key = split_id(focus)
        rows = t.q(store, Q.nodes_by_key(label), {"keys": [key]})
        if not rows:
            raise ValueError(f"{focus} is not in the graph")
        view.add_node(label, key, rows[0]["props"])
        _add_neighbours(t, store, view, focus, neighbour_limit)
    else:
        raise ValueError(f"unknown mode {mode!r}")

    if scope:
        _add_evidence_links(t, store, view, scope, include_inferred)
    if include_context and mode == "attack":
        for nid in [n.id for n in view.nodes.values() if n.kind in ("Host", "User", "IP", "Domain")]:
            if len(view.nodes) >= max_nodes:
                view.notes.append(f"Context capped at {max_nodes} nodes.")
                break
            _add_neighbours(t, store, view, nid, 6)
    for nid in expanded:
        if len(view.nodes) >= max_nodes:
            view.notes.append(f"View capped at {max_nodes} nodes; collapse some nodes to expand more.")
            break
        try:
            if nid not in view.nodes:
                label, key = split_id(nid)
                rows = t.q(store, Q.nodes_by_key(label), {"keys": [key]})
                if not rows:
                    continue
                view.add_node(label, key, rows[0]["props"])
            _add_neighbours(t, store, view, nid, neighbour_limit)
        except ValueError:
            continue
    if include_events:
        _add_events(t, store, view, events_per_edge)
    if include_detection_nodes and scope:
        _add_detection_nodes(t, store, view, scope)
    _annotate_detections(t, store, view, severity_of)
    return t.done()


# =========================================================================== inspector

def node_details(store: GraphStore, nid: str, detections: list[Detection], limit: int = 40) -> dict[str, Any]:
    """Everything the inspector shows for one node, read from Relate."""
    label, key = split_id(nid)
    by_id = {d.id: d for d in detections}
    out: dict[str, Any] = {"id": nid, "label": label, "key": key}
    if label == "Detection":
        d = by_id.get(key)
        out.update(props={"title": d.title, "severity": d.severity, "rule": d.rule_id} if d else {},
                   detections=[key] if d else [], relationships=[], events=[])
        return out
    rows = store.query(Q.nodes_by_key(label), {"keys": [key]}).rows
    if not rows:
        raise ValueError(f"{nid} is not in the graph")
    out["props"] = {k: v for k, v in rows[0]["props"].items() if k != "raw"}
    dets = store.query(Q.node_detections(label), {"keys": [key]}).rows
    out["detections"] = sorted({d for d in (dets[0]["dets"] if dets else []) if d in by_id},
                               key=lambda d: (-by_id[d].severity_rank, d))
    if label == "Event":
        out["raw"] = rows[0]["props"].get("raw")
        out["relationships"] = [{"direction": "out", "type": r["link"], "label": r["label"], "key": r["key"],
                                 "name": _display(r["label"], r["key"], r["props"]), "props": {}}
                                for r in store.query(Q.EVENT_LINKS, {"ids": [key]}).rows]
        out["events"] = []
    else:
        rels = []
        for direction in ("out", "in"):
            for r in store.query(Q.neighbours(label, direction), {"key": key, "limit": limit}).rows:
                rels.append({"direction": direction, "type": r["type"], "label": r["m_label"], "key": r["m_key"],
                             "name": _display(r["m_label"], r["m_key"], r["m_props"]),
                             "props": _scalar_props(r["r_props"])})
        out["relationships"] = rels
        out["relationship_total"] = store.query(Q.degree(label), {"key": key}).rows[0]["n"]
        out["events"] = store.query(Q.events_of(label), {"key": key}).rows
    out["evidence_links"] = [dict(l, detection=d.id) for d in detections for l in d.evidence_links
                             if nid in (node_id(l["source_label"], l["source_key"]),
                                        node_id(l["target_label"], l["target_key"]))]
    return out


def entity_index(store: GraphStore) -> list[dict[str, Any]]:
    """Users, hosts, IPs and domains with their degree, for the entity picker."""
    return store.query(Q.ENTITY_INDEX).rows
