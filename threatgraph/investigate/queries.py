"""Read-only Cypher behind the graph explorer and the attack timeline.

Everything the explorer draws comes from these statements. Labels cannot be
Cypher parameters, so the few label-specific statements are built only from
the fixed allow-list ``NODE_KEYS``.
"""

from __future__ import annotations

from threatgraph.ingest.extractor import ENTITY_KEYS

ENTITY_LABELS = ("User", "Host", "IP", "Domain", "Process")
NODE_KEYS = {**ENTITY_KEYS, "Event": "id", "Detection": "id"}

# Unique key of any entity/event/detection node, in one expression.
KEY_EXPR = ("CASE WHEN {v}:Process THEN {v}.guid WHEN {v}:IP THEN {v}.address "
            "WHEN {v}:Event OR {v}:Detection THEN {v}.id ELSE {v}.name END")


def key_of(var: str) -> str:
    return KEY_EXPR.format(v=var)


# Entity relationships supported by events that the selected detections cite as evidence.
# An edge counts only when the citing event is one of the events the relationship was
# derived from (r.event_ids), or - for the two derived types that keep no event list -
# when the event links both endpoints the same way the derivation does.
EVIDENCED_EDGES = f"""
MATCH (d:Detection)-[:EVIDENCE]->(e:Event)
WHERE d.id IN $detections
MATCH (e)-[l1]->(a)
MATCH (e)-[l2]->(b)
MATCH (a)-[r]->(b)
WHERE (r.event_ids IS NOT NULL AND e.id IN r.event_ids)
   OR (type(r) = 'HAS_IP' AND e.source IN ['network', 'dns'] AND type(l1) = 'ON_HOST' AND type(l2) = 'FROM_IP')
   OR (type(r) = 'RESOLVES_TO' AND type(l1) = 'QUERIED' AND type(l2) = 'RESOLVED_TO')
WITH a, r, b, collect(DISTINCT e.id) AS eids, collect(DISTINCT d.id) AS dets,
     min(e.ts) AS first_cited, max(e.ts) AS last_cited
RETURN labels(a)[0] AS a_label, {key_of('a')} AS a_key, properties(a) AS a_props,
       type(r) AS type, properties(r) AS r_props,
       labels(b)[0] AS b_label, {key_of('b')} AS b_key, properties(b) AS b_props,
       eids, dets, first_cited, last_cited
ORDER BY first_cited
"""

def node_detections(label: str) -> str:
    """Detections referencing each node: directly (AFFECTS / EVIDENCE) or through a cited event."""
    if label not in NODE_KEYS or label == "Detection":
        raise ValueError(f"unknown node label {label!r}")
    via_event = "" if label == "Event" else "OPTIONAL MATCH (d2:Detection)-[:EVIDENCE]->(:Event)-->(n)"
    d2 = "" if label == "Event" else " + collect(DISTINCT d2.id)"
    return f"""
UNWIND $keys AS k
MATCH (n:{label} {{{NODE_KEYS[label]}: k}})
OPTIONAL MATCH (d1:Detection)-[:AFFECTS|EVIDENCE]->(n)
{via_event}
WITH k, collect(DISTINCT d1.id){d2} AS dets
RETURN k AS key, dets"""


def nodes_by_key(label: str) -> str:
    if label not in NODE_KEYS:
        raise ValueError(f"unknown node label {label!r}")
    return f"UNWIND $keys AS k MATCH (n:{label} {{{NODE_KEYS[label]}: k}}) RETURN k AS key, properties(n) AS props"


def neighbours(label: str, direction: str) -> str:
    """Entity neighbours of one node, newest relationships first (events/findings excluded)."""
    if label not in NODE_KEYS:
        raise ValueError(f"unknown node label {label!r}")
    pattern = "(n)-[r]->(m)" if direction == "out" else "(n)<-[r]-(m)"
    return f"""
MATCH (n:{label} {{{NODE_KEYS[label]}: $key}})
MATCH {pattern}
WHERE m:User OR m:Host OR m:IP OR m:Domain OR m:Process
WITH r, m ORDER BY coalesce(r.last_seen, r.ts, r.first_seen) DESC
RETURN type(r) AS type, properties(r) AS r_props, labels(m)[0] AS m_label, {key_of('m')} AS m_key,
       properties(m) AS m_props
LIMIT $limit"""


def degree(label: str) -> str:
    if label not in NODE_KEYS:
        raise ValueError(f"unknown node label {label!r}")
    return f"""
MATCH (n:{label} {{{NODE_KEYS[label]}: $key}})-[r]-(m)
WHERE m:User OR m:Host OR m:IP OR m:Domain OR m:Process
RETURN count(r) AS n"""


# An event and everything it links to (the raw facts behind it).
EVENT_LINKS = f"""
UNWIND $ids AS id
MATCH (e:Event {{id: id}})-[l]->(n)
RETURN e.id AS event_id, type(l) AS link, labels(n)[0] AS label, {key_of('n')} AS key, properties(n) AS props
"""

EVENTS_BY_ID = """
UNWIND $ids AS id
MATCH (e:Event {id: id})
RETURN e.id AS id, e.ts AS ts, e.source AS source, e.type AS type, e.summary AS summary,
       e.image AS image, e.command_line AS command_line, e.src_file AS src_file, e.line_no AS line_no
ORDER BY ts
"""


def events_of(label: str) -> str:
    """Events linked to one entity (any link type), oldest first."""
    if label not in ENTITY_KEYS:
        raise ValueError(f"unknown entity label {label!r}")
    return f"""
MATCH (e:Event)-[l]->(n:{label} {{{ENTITY_KEYS[label]}: $key}})
OPTIONAL MATCH (d:Detection)-[:EVIDENCE]->(e)
WITH e, collect(DISTINCT type(l)) AS links, collect(DISTINCT d.id) AS dets
RETURN e.id AS id, e.ts AS ts, e.source AS source, e.type AS type, e.summary AS summary, links, dets
ORDER BY ts
"""


DETECTIONS_CITING = """
UNWIND $ids AS id
MATCH (d:Detection)-[:EVIDENCE]->(e:Event {id: id})
RETURN e.id AS event_id, collect(d.id) AS dets
"""

AFFECTED_BY = """
MATCH (d:Detection)-[:AFFECTS]->(n)
WHERE d.id IN $detections
RETURN d.id AS detection, labels(n)[0] AS label, """ + key_of("n") + """ AS key, properties(n) AS props
"""

ENTITY_INDEX = f"""
MATCH (n) WHERE n:User OR n:Host OR n:IP OR n:Domain
OPTIONAL MATCH (n)-[r]-(m) WHERE m:User OR m:Host OR m:IP OR m:Domain OR m:Process
RETURN labels(n)[0] AS label, {key_of('n')} AS key, count(r) AS degree
ORDER BY label, key
"""

# ------------------------------------------------------------------ timeline

TIMELINE_EVENTS = """
MATCH (d:Detection)-[:EVIDENCE]->(e:Event)
WITH e, collect(DISTINCT d.id) AS dets, collect(DISTINCT d.rule_id) AS rules, max(d.severity_rank) AS sev_rank
OPTIONAL MATCH (e)-[:ON_HOST]->(h:Host)
OPTIONAL MATCH (e)-[:BY_USER]->(u:User)
OPTIONAL MATCH (e)-[:FROM_IP]->(s:IP)
OPTIONAL MATCH (e)-[:TO_IP]->(t:IP)
OPTIONAL MATCH (e)-[:QUERIED]->(q:Domain)
OPTIONAL MATCH (e)-[:CREATED]->(p:Process)
OPTIONAL MATCH (e)-[:PARENT]->(pp:Process)
OPTIONAL MATCH (dn:Domain)-[:RESOLVES_TO]->(t)
WITH e, dets, rules, sev_rank, h, u, s, t, q, p, pp, collect(DISTINCT dn.name) AS dst_domains
RETURN e.id AS id, e.ts AS ts, e.source AS source, e.type AS type, e.summary AS summary,
       e.image AS image, e.command_line AS command_line, e.dst_port AS dst_port,
       e.bytes_out AS bytes_out, e.bytes_in AS bytes_in, e.logon_type AS logon_type,
       h.name AS host, u.name AS user, s.address AS src_ip, t.address AS dst_ip, q.name AS query,
       p.guid AS process_guid, p.name AS process, pp.guid AS parent_guid, pp.name AS parent,
       dst_domains, dets, rules, sev_rank
ORDER BY ts
"""

EVENT_TIME_BOUNDS = "MATCH (e:Event) RETURN min(e.ts) AS first, max(e.ts) AS last"
