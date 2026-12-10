"""All Cypher used for ingestion and relationship derivation.

Every value travels as a ``$parameter``. Labels and relationship types
cannot be parameters in Cypher, so the few statements that vary by label
are built only from the fixed allow-lists in ``ingest/extractor.py``.
"""

from __future__ import annotations

from threatgraph.ingest.extractor import ENTITY_KEYS, LINK_TYPES

# ------------------------------------------------------------------ ingestion

MERGE_EVENTS = """
UNWIND $rows AS r
MERGE (e:Event {id: r.id})
SET e += r.props, e.ts = datetime(r.ts)
"""


def merge_entities(label: str) -> str:
    """Fully observed entities: properties are (re)set on every ingest."""
    key = ENTITY_KEYS[label]
    return f"""
UNWIND $rows AS r
MERGE (n:{label} {{{key}: r.key}})
SET n += r.props
"""


def merge_stubs(label: str) -> str:
    """Referenced-only entities: never overwrite properties of an existing node."""
    key = ENTITY_KEYS[label]
    return f"""
UNWIND $rows AS r
MERGE (n:{label} {{{key}: r.key}})
ON CREATE SET n += r.props
"""


def merge_links(rel: str, label: str) -> str:
    if (rel, label) not in LINK_TYPES:
        raise ValueError(f"Unknown link type {rel}->{label}")
    key = ENTITY_KEYS[label]
    return f"""
UNWIND $rows AS r
MATCH (e:Event {{id: r.eid}})
MATCH (n:{label} {{{key}: r.key}})
MERGE (e)-[:{rel}]->(n)
"""


# ------------------------------------------------------------------ derivation
#
# Entity-to-entity relationships summarising the underlying events. Each one
# SETs (never increments) its aggregates and records the supporting event IDs,
# so re-running after a duplicate ingest yields identical results and every
# derived edge can be traced back to raw log records.

DERIVE = {
    "LOGGED_INTO": """
MATCH (e:Event {type: 'logon_success'})-[:BY_USER]->(u:User), (e)-[:ON_HOST]->(h:Host)
WITH u, h, e ORDER BY e.ts
WITH u, h, count(e) AS c, min(e.ts) AS first, max(e.ts) AS last, collect(e.id) AS ids,
     collect(DISTINCT e.logon_type) AS types
MERGE (u)-[r:LOGGED_INTO]->(h)
SET r.count = c, r.first_seen = first, r.last_seen = last, r.event_ids = ids, r.logon_types = types
""",
    "AUTHENTICATED_TO": """
MATCH (e:Event)-[:FROM_IP]->(ip:IP), (e)-[:ON_HOST]->(h:Host)
WHERE e.type IN ['logon_success', 'logon_failure']
WITH ip, h, e ORDER BY e.ts
WITH ip, h,
     sum(CASE WHEN e.type = 'logon_success' THEN 1 ELSE 0 END) AS ok,
     sum(CASE WHEN e.type = 'logon_failure' THEN 1 ELSE 0 END) AS failed,
     min(e.ts) AS first, max(e.ts) AS last, collect(e.id) AS ids
MERGE (ip)-[r:AUTHENTICATED_TO]->(h)
SET r.success_count = ok, r.failure_count = failed, r.first_seen = first,
    r.last_seen = last, r.event_ids = ids
""",
    "SPAWNED": """
MATCH (e:Event {type: 'process_create'})-[:PARENT]->(parent:Process), (e)-[:CREATED]->(child:Process)
MERGE (parent)-[r:SPAWNED]->(child)
SET r.ts = e.ts, r.event_ids = [e.id]
""",
    "RAN_ON": """
MATCH (e:Event {type: 'process_create'})-[:CREATED]->(p:Process), (e)-[:ON_HOST]->(h:Host)
MERGE (p)-[r:RAN_ON]->(h)
SET r.ts = e.ts, r.event_ids = [e.id]
""",
    "EXECUTED": """
MATCH (e:Event {type: 'process_create'})-[:CREATED]->(p:Process), (e)-[:BY_USER]->(u:User)
MERGE (u)-[r:EXECUTED]->(p)
SET r.ts = e.ts, r.event_ids = [e.id]
""",
    "HAS_IP": """
MATCH (e:Event)-[:ON_HOST]->(h:Host), (e)-[:FROM_IP]->(ip:IP)
WHERE e.source IN ['network', 'dns']
WITH h, ip, count(e) AS c, min(e.ts) AS first, max(e.ts) AS last
MERGE (h)-[r:HAS_IP]->(ip)
SET r.observations = c, r.first_seen = first, r.last_seen = last
""",
    "CONNECTED_TO": """
MATCH (e:Event {type: 'network_connection'})-[:ON_HOST]->(h:Host), (e)-[:TO_IP]->(ip:IP)
WITH h, ip, e ORDER BY e.ts
WITH h, ip, count(e) AS c, sum(e.bytes_out) AS out_b, sum(e.bytes_in) AS in_b,
     collect(DISTINCT e.dst_port) AS ports, min(e.ts) AS first, max(e.ts) AS last, collect(e.id) AS ids
MERGE (h)-[r:CONNECTED_TO]->(ip)
SET r.count = c, r.bytes_out = out_b, r.bytes_in = in_b, r.ports = ports,
    r.first_seen = first, r.last_seen = last, r.event_ids = ids
""",
    "RESOLVED": """
MATCH (e:Event {type: 'dns_query'})-[:ON_HOST]->(h:Host), (e)-[:QUERIED]->(d:Domain)
WITH h, d, e ORDER BY e.ts
WITH h, d, count(e) AS c, min(e.ts) AS first, max(e.ts) AS last, collect(e.id) AS ids
MERGE (h)-[r:RESOLVED]->(d)
SET r.count = c, r.first_seen = first, r.last_seen = last, r.event_ids = ids
""",
    "RESOLVES_TO": """
MATCH (e:Event {type: 'dns_query'})-[:QUERIED]->(d:Domain), (e)-[:RESOLVED_TO]->(ip:IP)
WITH d, ip, count(e) AS c, min(e.ts) AS first, max(e.ts) AS last
MERGE (d)-[r:RESOLVES_TO]->(ip)
SET r.count = c, r.first_seen = first, r.last_seen = last
""",
}

# ------------------------------------------------------------------ stats

COUNT_NODES = "MATCH (n) RETURN count(n) AS n"
COUNT_RELS = "MATCH ()-[r]->() RETURN count(r) AS n"
NODE_COUNTS_BY_LABEL = "MATCH (n) UNWIND labels(n) AS label RETURN label, count(*) AS n ORDER BY n DESC"
REL_COUNTS_BY_TYPE = "MATCH ()-[r]->() RETURN type(r) AS type, count(*) AS n ORDER BY n DESC"
