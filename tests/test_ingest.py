"""Loading into Relate: counts, idempotency, raw preservation, persistence, atomicity."""

import json

import pytest

from threatgraph.db import GraphStore, GraphStoreError
from threatgraph.db import queries as Q
from threatgraph.ingest import loader
from threatgraph.ingest.loader import ingest_directory


def _snapshot(store):
    return (
        {r["label"]: r["n"] for r in store.query(Q.NODE_COUNTS_BY_LABEL).rows},
        {r["type"]: r["n"] for r in store.query(Q.REL_COUNTS_BY_TYPE).rows},
    )


def test_event_and_rejection_counts(loaded, dataset_dir):
    store, report = loaded
    manifest = json.loads((dataset_dir / "manifest.json").read_text())
    assert store.query("MATCH (e:Event) RETURN count(e) AS n").scalar() == manifest["valid_events"]
    assert len(report.issues) == len(manifest["malformed_injected"])
    assert report.missing_files == []


def test_every_event_has_a_host_and_raw_record(loaded):
    store, _ = loaded
    orphan = store.query("MATCH (e:Event) WHERE NOT (e)-[:ON_HOST]->(:Host) AND NOT (e)-[:FROM_IP]->(:IP) "
                         "RETURN count(e) AS n").scalar()
    assert orphan == 0
    assert store.query("MATCH (e:Event) WHERE e.raw IS NULL OR e.src_file IS NULL OR e.line_no IS NULL "
                       "RETURN count(e) AS n").scalar() == 0


def test_raw_record_matches_source_file(loaded, dataset_dir):
    store, _ = loaded
    rows = store.query("MATCH (e:Event) RETURN e.src_file AS f, e.line_no AS ln, e.raw AS raw "
                       "ORDER BY e.id LIMIT 300").rows
    files = {}
    for r in rows:
        lines = files.setdefault(r["f"], (dataset_dir / r["f"]).read_text(encoding="utf-8").split("\n"))
        assert lines[r["ln"] - 1] == r["raw"]


def test_relationships_created_per_source(loaded):
    store, _ = loaded
    q = lambda c: store.query(c).scalar()
    assert q("MATCH (e:Event {source:'process'}) WHERE NOT (e)-[:CREATED]->(:Process) RETURN count(e) AS n") == 0
    assert q("MATCH (e:Event {source:'network'}) WHERE NOT (e)-[:TO_IP]->(:IP) RETURN count(e) AS n") == 0
    assert q("MATCH (e:Event {source:'dns'}) WHERE NOT (e)-[:QUERIED]->(:Domain) RETURN count(e) AS n") == 0
    assert q("MATCH (e:Event {source:'auth'}) WHERE NOT (e)-[:BY_USER]->(:User) RETURN count(e) AS n") == 0
    for rel in Q.DERIVE:
        assert q(f"MATCH ()-[r:{rel}]->() RETURN count(r) AS n") > 0, rel


def test_missing_optional_field_creates_no_link(loaded):
    """Interactive logons log IpAddress '-': the event exists but has no FROM_IP."""
    store, _ = loaded
    n = store.query("MATCH (e:Event {type:'logon_success', logon_type: 2}) "
                    "WHERE NOT (e)-[:FROM_IP]->() RETURN count(e) AS n").scalar()
    assert n > 0
    assert store.query("MATCH (ip:IP) WHERE ip.address IS NULL OR ip.address = '-' "
                       "RETURN count(ip) AS n").scalar() == 0


def test_redelivered_dns_line_stored_once(loaded, dataset_dir):
    store, _ = loaded
    lines = [l for l in (dataset_dir / "dns.jsonl").read_text(encoding="utf-8").split("\n") if l.strip()]
    dupes = {l for l in lines if lines.count(l) > 1}
    assert len(dupes) == 1
    qid = json.loads(dupes.pop())["query_id"]
    assert store.query("MATCH (e:Event {id: $id}) RETURN count(e) AS n",
                       {"id": f"DNS-{qid:06d}"}).scalar() == 1


def test_derived_edges_trace_back_to_events(loaded):
    store, _ = loaded
    bad = store.query("""
        MATCH (h:Host)-[r:CONNECTED_TO]->(ip:IP)
        WITH h, ip, r LIMIT 50
        UNWIND r.event_ids AS eid
        OPTIONAL MATCH (e:Event {id: eid})-[:ON_HOST]->(h)
        WITH r, eid, e WHERE e IS NULL OR NOT (e)-[:TO_IP]->(ip)
        RETURN count(*) AS n""").scalar()
    assert bad == 0


def test_duplicate_ingestion_is_idempotent(tmp_path, dataset_dir):
    store = GraphStore(tmp_path / "graph_db")
    try:
        ingest_directory(store, dataset_dir)
        first = _snapshot(store)
        c2_first = store.query("MATCH (:Host)-[r:CONNECTED_TO]->(:IP {address:'203.0.113.66'}) "
                               "RETURN r.count AS c, r.bytes_out AS b").rows
        rep2 = ingest_directory(store, dataset_dir)
        assert _snapshot(store) == first
        assert rep2.load.nodes_created == 0 and rep2.load.rels_created == 0
        assert store.query("MATCH (:Host)-[r:CONNECTED_TO]->(:IP {address:'203.0.113.66'}) "
                           "RETURN r.count AS c, r.bytes_out AS b").rows == c2_first
        # Full process details survive re-ingest (stub MERGE never overwrites them).
        assert store.query("MATCH (p:Process {name:'updsvc.exe'}) RETURN p.command_line AS c").scalar()
    finally:
        store.close()


def test_persistence_across_reopen(tmp_path, dataset_dir):
    path = tmp_path / "graph_db"
    s = GraphStore(path)
    ingest_directory(s, dataset_dir)
    before = _snapshot(s)
    s.close()
    s2 = GraphStore(path)
    try:
        assert _snapshot(s2) == before
        assert s2.query("SHOW CONSTRAINTS").rows  # schema persisted too
    finally:
        s2.close()


def test_failed_load_rolls_back_everything(tmp_path, dataset_dir, monkeypatch):
    store = GraphStore(tmp_path / "graph_db")
    try:
        monkeypatch.setitem(loader.Q.DERIVE, "BROKEN", "MATCH (n RETURN n")  # fails after writes
        with pytest.raises(GraphStoreError):
            ingest_directory(store, dataset_dir)
        assert store.query("MATCH (n) RETURN count(n) AS n").scalar() == 0
    finally:
        store.close()


def test_empty_directory_is_a_clear_error(tmp_path):
    store = GraphStore(tmp_path / "graph_db")
    try:
        with pytest.raises(ValueError, match="No parsable events"):
            ingest_directory(store, tmp_path)
    finally:
        store.close()
