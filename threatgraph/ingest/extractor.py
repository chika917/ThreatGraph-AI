"""Turn normalized events into graph rows: entities, events, and event->entity links.

This module is pure Python (no database). It deduplicates entities in memory
and emits rows shaped for batched ``UNWIND ... MERGE`` statements.

Graph model (event-centric, so every fact traces to a raw record):

    (:Event)-[:ON_HOST]->(:Host)        host where the event was observed / originated
    (:Event)-[:BY_USER]->(:User)        account that logged on / ran the process
    (:Event)-[:FROM_IP]->(:IP)          source address
    (:Event)-[:TO_IP]->(:IP)            destination address (network)
    (:Event)-[:CREATED]->(:Process)     process the event created
    (:Event)-[:PARENT]->(:Process)      parent of that process
    (:Event)-[:QUERIED]->(:Domain)      DNS name looked up
    (:Event)-[:RESOLVED_TO]->(:IP)      DNS answer

Entity-to-entity relationships (LOGGED_INTO, SPAWNED, CONNECTED_TO, ...)
are derived from these afterwards, in Cypher; see ``db/queries.py``.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable

from threatgraph.ingest.models import NormalizedEvent

# Label -> unique key property. Used by schema constraints and link MATCHes.
ENTITY_KEYS = {
    "User": "name",
    "Host": "name",
    "IP": "address",
    "Process": "guid",
    "Domain": "name",
}

# Every (relationship type, target label) pair the extractor may emit.
LINK_TYPES = {
    ("ON_HOST", "Host"), ("BY_USER", "User"), ("FROM_IP", "IP"), ("TO_IP", "IP"),
    ("CREATED", "Process"), ("PARENT", "Process"), ("QUERIED", "Domain"), ("RESOLVED_TO", "IP"),
}


def _clean(d: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in d.items() if v is not None}


def _basename(path: str | None) -> str | None:
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower() if path else None


# Explicit internal ranges. NOT ipaddress.is_private: that also returns True
# for documentation/test ranges (RFC 5737 etc.), which would mislabel
# external attacker infrastructure as internal.
INTERNAL_NETWORKS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",     # RFC 1918
    "127.0.0.0/8", "169.254.0.0/16",                      # loopback, link-local
    "fc00::/7", "fe80::/10", "::1/128",                   # IPv6 ULA, link-local, loopback
)]


def is_internal_ip(addr: str) -> bool:
    ip = ipaddress.ip_address(addr)
    return any(ip in net for net in INTERNAL_NETWORKS if net.version == ip.version)


def _ip_props(addr: str) -> dict[str, Any]:
    return {"address": addr, "is_internal": is_internal_ip(addr), "version": ipaddress.ip_address(addr).version}


@dataclass
class GraphBatch:
    # label -> key -> props
    entities: dict[str, dict[str, dict[str, Any]]] = field(default_factory=lambda: defaultdict(dict))
    # label -> key -> props, for entities only seen as a *reference* (e.g. a parent
    # process whose own creation event is outside the log window). Loaded with
    # ON CREATE SET so they never overwrite a fully observed entity.
    stubs: dict[str, dict[str, dict[str, Any]]] = field(default_factory=lambda: defaultdict(dict))
    events: list[dict[str, Any]] = field(default_factory=list)
    # (rel_type, label) -> list of {"eid": ..., "key": ...}
    links: dict[tuple[str, str], list[dict[str, str]]] = field(default_factory=lambda: defaultdict(list))

    # ---- builders ---------------------------------------------------------------

    def entity(self, label: str, key: str, props: dict[str, Any]) -> str:
        existing = self.entities[label].setdefault(key, {})
        existing.update(_clean(props))
        self.stubs[label].pop(key, None)
        return key

    def stub(self, label: str, key: str, props: dict[str, Any]) -> str:
        if key not in self.entities[label]:
            self.stubs[label].setdefault(key, {}).update(_clean(props))
        return key

    def link(self, rel: str, label: str, event_id: str, key: str | None) -> None:
        if key is None:
            return
        if (rel, label) not in LINK_TYPES:
            raise ValueError(f"Unknown link type {rel}->{label}")
        self.links[(rel, label)].append({"eid": event_id, "key": key})

    # ---- stats ------------------------------------------------------------------

    def counts(self) -> dict[str, int]:
        out = {f"entity:{lbl}": len(v) for lbl, v in self.entities.items() if v}
        out.update({f"stub:{lbl}": len(v) for lbl, v in self.stubs.items() if v})
        out["events"] = len(self.events)
        out["links"] = sum(len(v) for v in self.links.values())
        return out


def extract(events: Iterable[NormalizedEvent]) -> GraphBatch:
    """Build a deduplicated GraphBatch from normalized events.

    Duplicate events (same event_id, e.g. a re-delivered log line) are kept
    once; the first occurrence wins.
    """
    batch = GraphBatch()
    seen: set[str] = set()

    for ev in events:
        if ev.event_id in seen:
            continue
        seen.add(ev.event_id)
        eid = ev.event_id
        batch.events.append({"id": eid, "ts": ev.timestamp.isoformat(), "props": ev.to_props()})

        if ev.host:
            batch.link("ON_HOST", "Host", eid, batch.entity("Host", ev.host, {"name": ev.host}))
        if ev.user:
            batch.link("BY_USER", "User", eid,
                       batch.entity("User", ev.user, {"name": ev.user, "domain": ev.user_domain}))
        if ev.src_ip:
            batch.link("FROM_IP", "IP", eid, batch.entity("IP", ev.src_ip, _ip_props(ev.src_ip)))
        if ev.dst_ip:
            batch.link("TO_IP", "IP", eid, batch.entity("IP", ev.dst_ip, _ip_props(ev.dst_ip)))

        if ev.source == "process" and ev.process_guid:
            batch.link("CREATED", "Process", eid, batch.entity("Process", ev.process_guid, {
                "guid": ev.process_guid, "pid": ev.process_id, "image": ev.image,
                "name": _basename(ev.image), "command_line": ev.command_line,
                "hashes": ev.hashes, "host": ev.host, "user": ev.user,
            }))
            if ev.parent_guid:
                batch.link("PARENT", "Process", eid, batch.stub("Process", ev.parent_guid, {
                    "guid": ev.parent_guid, "image": ev.parent_image,
                    "name": _basename(ev.parent_image), "host": ev.host,
                }))

        if ev.source == "dns" and ev.query:
            batch.link("QUERIED", "Domain", eid, batch.entity("Domain", ev.query, {"name": ev.query}))
            for ans in ev.answers:
                batch.link("RESOLVED_TO", "IP", eid, batch.entity("IP", ans, _ip_props(ans)))

    return batch
