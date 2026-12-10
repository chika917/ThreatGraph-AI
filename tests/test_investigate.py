"""Phase 4: graph explorer data, attack-path reconstruction, timeline and navigation data.

Assertions about the attack are checked against the generator's answer key
(ground_truth), never against numbers copied from the app's own output.
"""

import time
from datetime import timedelta

import pytest

from threatgraph.data.generator import generate
from threatgraph.db import GraphStore
from threatgraph.detection.engine import load_detections, run_detections
from threatgraph.ingest.loader import ingest_directory
from threatgraph.investigate import graph as G
from threatgraph.investigate.graph import build_view, node_details, node_id
from threatgraph.investigate.stages import classify
from threatgraph.investigate.timeline import (
    attack_window, filter_events, group_repeats, load_timeline, stage_map, stage_summary,
)
from threatgraph.ui.theme import SEVERITY, kv, link_item
from threatgraph.viz.graph_component import INFERRED_COLOR, SHAPES, stage_layout, to_vis

INFERRED_RELATIONS = {"LIKELY_INITIATED", "TIMING_ONLY_CANDIDATE", "COMMAND_LINE_NAMES"}


@pytest.fixture(scope="module")
def inv(tmp_path_factory, dataset_dir):
    store = GraphStore(tmp_path_factory.mktemp("inv") / "graph_db")
    ingest_directory(store, dataset_dir)
    run_detections(store)
    dets = load_detections(store)
    tl = load_timeline(store, dets)
    yield store, dets, tl
    store.close()


@pytest.fixture(scope="module")
def attack(inv):
    store, dets, tl = inv
    return build_view(store, dets, stage_of=stage_map(tl))


@pytest.fixture(scope="module")
def benign(tmp_path_factory):
    out = tmp_path_factory.mktemp("benign_logs")
    generate(out, include_attack=False)
    store = GraphStore(tmp_path_factory.mktemp("benign") / "graph_db")
    ingest_directory(store, out)
    run_detections(store)
    yield store
    store.close()


def _det(dets, rule):
    return next(d for d in dets if d.rule_id == rule)


# =========================================================================== graph query correctness

def test_every_stored_attack_edge_exists_in_relate_and_rests_on_cited_evidence(inv, attack):
    store, dets, _ = inv
    start = G.attack_start(dets)
    cited = {e for d in dets for e in d.event_ids}
    stored = [e for e in attack.edges.values() if e.stored]
    assert len(stored) >= 20
    for e in stored:
        (al, ak), (bl, bk) = G.split_id(e.source), G.split_id(e.target)
        n = store.query(f"MATCH (a:{al} {{{G.Q.NODE_KEYS[al]}: $a}})-[r:{e.type}]->(b:{bl} {{{G.Q.NODE_KEYS[bl]}: $b}}) "
                        "RETURN count(r) AS n", {"a": ak, "b": bk}).scalar()
        assert n == 1, e.id
        assert e.event_ids and set(e.event_ids) <= cited, e.id
        ts = [r["ts"] for r in store.query("UNWIND $ids AS i MATCH (x:Event {id: i}) RETURN x.ts AS ts",
                                           {"ids": e.event_ids}).rows]
        assert max(ts) >= start, f"{e.id} rests only on pre-attack events"


def test_attack_path_reconstructs_the_kill_chain(attack, ground_truth):
    gt = ground_truth
    must = [node_id("User", gt["victim_user"]), node_id("Host", gt["victim_host"]), node_id("IP", gt["victim_ip"]),
            node_id("User", gt["compromised_admin"]), node_id("Domain", gt["c2"]["domain"]),
            node_id("IP", gt["c2"]["ip"]), node_id("Domain", gt["exfil"]["domain"]), node_id("IP", gt["exfil"]["ip"])]
    must += [node_id("Host", h) for h in gt["lateral_targets"]]
    missing = [m for m in must if m not in attack.nodes]
    assert not missing
    stage = {nid: attack.nodes[nid].stage for nid in must}
    assert stage[node_id("Host", gt["victim_host"])] == "initial_access"
    assert stage[node_id("IP", gt["c2"]["ip"])] == "c2"
    assert stage[node_id("User", gt["compromised_admin"])] == "credential_access"
    assert stage[node_id("IP", gt["exfil"]["ip"])] == "exfiltration"
    ts = {nid: attack.nodes[nid].stage_ts for nid in must}
    assert ts[node_id("Host", gt["victim_host"])] < ts[node_id("IP", gt["c2"]["ip"])] \
        < ts[node_id("User", gt["compromised_admin"])] < ts[node_id("IP", gt["exfil"]["ip"])]


def test_attack_path_is_connected_from_phishing_to_exfiltration(attack, ground_truth):
    """A path exists (ignoring direction) from the victim user to the exfiltration IP, using only attack edges."""
    adj = {}
    for e in attack.edges.values():
        adj.setdefault(e.source, set()).add(e.target)
        adj.setdefault(e.target, set()).add(e.source)
    start, goal = node_id("User", ground_truth["victim_user"]), node_id("IP", ground_truth["exfil"]["ip"])
    seen, todo = {start}, [start]
    while todo:
        for m in adj.get(todo.pop(), ()):
            if m not in seen:
                seen.add(m)
                todo.append(m)
    assert goal in seen


def test_every_attack_node_is_referenced_by_a_detection(attack):
    for n in attack.nodes.values():
        assert n.detections and n.severity, n.id


def test_pre_attack_context_is_kept_out_of_the_attack_path(inv, attack, ground_truth):
    store, dets, tl = inv
    cached_edge = f"LOGGED_INTO|{node_id('User', ground_truth['compromised_admin'])}|" \
                  f"{node_id('Host', ground_truth['victim_host'])}"
    assert cached_edge not in attack.edges
    blast = build_view(store, dets, mode="detection", detection_id=_det(dets, "TG-R6").id, stage_of=stage_map(tl))
    assert cached_edge in blast.edges and not blast.edges[cached_edge].attack


# =========================================================================== observed vs inferred

def test_inferred_links_are_never_stored_in_the_graph(inv, attack):
    store, _, _ = inv
    types = {r["t"] for r in store.query("MATCH ()-[r]->() RETURN DISTINCT type(r) AS t").rows}
    assert not types & INFERRED_RELATIONS
    links = [e for e in attack.edges.values() if not e.stored]
    assert {e.type for e in links} >= {"LIKELY_INITIATED", "COMMAND_LINE_NAMES"}
    for e in links:
        assert e.basis and e.detections
        if e.type in ("LIKELY_INITIATED", "TIMING_ONLY_CANDIDATE"):
            assert e.evidence == "inferred"


def test_no_process_is_connected_to_network_activity_by_an_observed_edge(attack):
    """Logs never record which process opened a connection, so any Process->IP edge must be inferred."""
    for e in attack.edges.values():
        kinds = (attack.nodes[e.source].kind, attack.nodes[e.target].kind)
        if kinds == ("Process", "IP"):
            assert e.evidence == "inferred" and not e.stored, e.id


def test_observed_command_line_link_is_backed_by_the_event_text(inv, attack):
    store, _, _ = inv
    from threatgraph.detection.attribution import decode_encoded_command
    for e in attack.edges.values():
        if e.type == "COMMAND_LINE_NAMES":
            assert e.evidence == "observed"
            cmd = store.query("MATCH (x:Event {id: $id}) RETURN x.command_line AS c", {"id": e.event_ids[0]}).scalar()
            target = G.split_id(e.target)[1]
            assert target in cmd or target in (decode_encoded_command(cmd) or "")


def test_inferred_links_can_be_hidden(inv):
    store, dets, tl = inv
    v = build_view(store, dets, include_inferred=False, stage_of=stage_map(tl))
    assert not [e for e in v.edges.values() if e.evidence == "inferred"]


def test_detection_round_trip_keeps_evidence_links(inv):
    _, dets, _ = inv
    beacon = _det(dets, "TG-R4")
    assert any(l["kind"] == "inferred" for l in beacon.evidence_links)
    assert any(l["kind"] == "observed" for l in beacon.evidence_links)


# =========================================================================== views, expansion, details

def test_compact_hides_only_edges_implied_by_the_parent(attack):
    c = attack.compact()
    hidden = set(attack.edges) - set(c.edges)
    assert hidden and {attack.edges[h].type for h in hidden} <= {"EXECUTED", "RAN_ON"}
    parent = {e.target: e.source for e in attack.edges.values() if e.type == "SPAWNED"}
    def twin(e, proc):
        return f"{e.type}|{e.source}|{proc}" if e.type == "EXECUTED" else f"{e.type}|{proc}|{e.target}"

    for h in hidden:
        # Walk up the SPAWNED chain: every ancestor must have the same edge (same user / host),
        # and at least one ancestor must still show it - so hiding loses no information.
        e = attack.edges[h]
        proc = e.target if e.type == "EXECUTED" else e.source
        visible = False
        while proc in parent:
            proc = parent[proc]
            assert twin(e, proc) in attack.edges, f"{h} hidden but ancestor {proc} differs"
            if twin(e, proc) in c.edges:
                visible = True
                break
        assert visible, f"{h} hidden with no visible equivalent on any ancestor"


def test_entity_neighbourhood_and_expansion(inv, ground_truth):
    store, dets, _ = inv
    focus = node_id("Host", ground_truth["victim_host"])
    v = build_view(store, dets, mode="entity", focus=focus, neighbour_limit=10)
    assert focus in v.nodes and 1 < len(v.nodes) <= 11
    assert any("showing" in n for n in v.notes)            # truncation is reported, not silent
    dc = node_id("Host", "DC-01")
    v2 = build_view(store, dets, mode="entity", focus=focus, expanded=(dc,), neighbour_limit=10)
    assert dc in v2.nodes and len(v2.nodes) > len(v.nodes)


def test_events_and_detection_nodes_link_back_to_evidence(inv):
    store, dets, tl = inv
    d = _det(dets, "TG-R1")
    v = build_view(store, dets, mode="detection", detection_id=d.id, include_events=True,
                   include_detection_nodes=True, stage_of=stage_map(tl))
    events = [n for n in v.nodes.values() if n.kind == "Event"]
    assert events and all(n.key in d.event_ids for n in events)
    det = node_id("Detection", d.id)
    assert det in v.nodes
    assert {e.type for e in v.edges_of(det)} >= {"AFFECTS", "EVIDENCE"}


def test_view_is_capped(inv, attack):
    store, dets, tl = inv
    many = tuple(n for n in attack.nodes if n.startswith(("Host:", "User:", "IP:")))
    v = build_view(store, dets, expanded=many, max_nodes=40, stage_of=stage_map(tl))
    assert len(v.nodes) < 40 + 30 and any("capped" in n for n in v.notes)


def test_node_details_for_entity_and_event(inv, ground_truth):
    store, dets, _ = inv
    host = node_details(store, node_id("Host", ground_truth["victim_host"]), dets)
    assert host["detections"] and len(host["detections"]) == len(set(host["detections"]))
    assert host["relationships"] and host["events"]
    eid = _det(dets, "TG-R3").event_ids[0]
    ev = node_details(store, node_id("Event", eid), dets)
    assert ev["raw"] and _det(dets, "TG-R3").id in ev["detections"]
    with pytest.raises(ValueError):
        node_details(store, "Host:does-not-exist", dets)
    with pytest.raises(ValueError):
        node_details(store, "Bogus:x", dets)


def test_unknown_mode_and_bad_focus_are_rejected(inv):
    store, dets, _ = inv
    with pytest.raises(ValueError):
        build_view(store, dets, mode="nope")
    with pytest.raises(ValueError):
        build_view(store, dets, mode="entity", focus="Host:not-a-host")
    with pytest.raises(ValueError):
        build_view(store, dets, mode="detection", detection_id="NOPE-1")


# =========================================================================== rendering data

def test_vis_rendering_data(attack):
    nodes, edges = to_vis(attack.compact())
    by_id = {n["id"]: n for n in nodes}
    for n in attack.compact().nodes.values():
        v = by_id[n.id]
        assert v["shape"] == SHAPES[n.kind]["shape"]
        assert isinstance(v["title"], str) and n.name in v["title"]
        if n.severity:
            assert v["color"]["border"] == SEVERITY[n.severity]["color"]
            assert v["label"].startswith(SEVERITY[n.severity]["icon"])      # never colour alone
        else:
            assert v["borderWidth"] < 3
    for e in edges:
        assert e["label"]
        if "(inferred)" in e["label"]:
            assert e["dashes"] and e["color"]["color"] == INFERRED_COLOR
            assert "INFERRED - not directly observed" in e["title"]
        else:
            assert "INFERRED" not in e["title"]


def test_suspicious_and_benign_nodes_are_styled_differently(inv):
    store, dets, _ = inv
    flagged_hosts = {h for d in dets for h in d.hosts}
    benign_host = next(r["key"] for r in G.entity_index(store) if r["label"] == "Host" and r["key"] not in flagged_hosts)
    v = build_view(store, dets, mode="entity", focus=node_id("Host", benign_host))
    assert v.nodes[node_id("Host", benign_host)].severity is None
    nodes, _ = to_vis(v)
    styles = {n["id"]: n["borderWidth"] for n in nodes}
    assert styles[node_id("Host", benign_host)] < 3


def test_stage_layout_orders_columns_by_attack_progress(attack, ground_truth):
    pos, headers = stage_layout(attack.compact())
    assert set(pos) == set(attack.nodes)
    assert all(h["id"].startswith("__") and h["shape"] == "text" for h in headers)
    x = lambda nid: pos[nid][0]
    assert x(node_id("Host", ground_truth["victim_host"])) < x(node_id("IP", ground_truth["c2"]["ip"])) \
        < x(node_id("IP", ground_truth["exfil"]["ip"]))
    assert headers[0]["label"].replace("\n", " ").endswith("INITIAL ACCESS")
    assert all(len(line) <= 12 for h in headers for line in h["label"].split("\n"))


def test_html_helpers_escape_log_content():
    evil = '<img src=x onerror="alert(1)">'
    assert "<img" not in kv([("cmd", evil)])
    assert "<img" not in link_item({"kind": "inferred", "relation": "X", "basis": evil, "detection": evil})


# =========================================================================== timeline

def test_timeline_is_chronological_and_only_cited_events(inv):
    _, dets, tl = inv
    assert [e.ts for e in tl] == sorted(e.ts for e in tl)
    assert {e.event_id for e in tl} == {i for d in dets for i in d.event_ids}


def test_timeline_event_to_detection_navigation_is_consistent(inv):
    _, dets, tl = inv
    by_id = {d.id: d for d in dets}
    for ev in tl:
        assert ev.detections
        for did in ev.detections:
            assert ev.event_id in by_id[did].event_ids
        assert ev.severity == max((by_id[d] for d in ev.detections), key=lambda d: d.severity_rank).severity


def test_timeline_stages_follow_the_attack(inv, ground_truth):
    _, _, tl = inv
    order = [s["stage"] for s in stage_summary(tl) if s["stage"] != "context"]
    assert order == ["initial_access", "execution", "c2", "credential_access", "lateral_movement", "collection",
                     "exfiltration"]
    first = next(e for e in tl if e.stage == "initial_access")
    assert first.host == ground_truth["victim_host"] and first.user == ground_truth["victim_user"]
    win = attack_window(tl)
    assert all(e.ts < win[0] for e in tl if e.stage == "context")


def test_stage_classifier_rules():
    from datetime import datetime, timezone
    t = datetime(2026, 1, 1, tzinfo=timezone.utc)
    ev = lambda **k: {"ts": t, "source": "process", "image": "C:\\x\\cmd.exe", "command_line": "", **k}
    assert classify(ev(image="C:\\Office\\WINWORD.EXE"), ["TG-R3"], t) == "initial_access"
    assert classify(ev(command_line="rundll32 comsvcs.dll, MiniDump 624 x full"), ["TG-R3", "TG-R6"], t) \
        == "credential_access"
    assert classify(ev(), ["TG-R6", "TG-R3"], t) == "execution"           # most specific rule wins
    assert classify(ev(source="network"), ["TG-R5"], t) == "exfiltration"
    assert classify(ev(image="C:\\7z.exe"), ["TG-R5"], t) == "collection"
    assert classify(ev(), ["TG-R2"], t - timedelta(days=1)) == "lateral_movement"
    assert classify(ev(), ["TG-R2"], t + timedelta(seconds=1)) == "context"   # before the attack started


def test_grouping_preserves_every_event(inv):
    store, dets, tl = inv
    g = group_repeats(tl)
    assert sum(e.count for e in g) == len(tl)
    assert sorted(i for e in g for i in e.event_ids) == sorted(e.event_id for e in tl)
    assert all(e.count == 1 for e in g if e.category == "process")
    beacon = _det(dets, "TG-R4")
    biggest = max(g, key=lambda e: e.count)
    assert biggest.count == beacon.metrics["connections"] and biggest.category == "network"
    assert [e.ts for e in g] == sorted(e.ts for e in g)


def test_timeline_filters(inv, ground_truth):
    _, dets, tl = inv
    assert filter_events(tl) == tl
    assert filter_events(tl, severities=[]) == []
    assert all(e.severity == "high" for e in filter_events(tl, severities=["high"]))
    assert all(e.category == "auth" for e in filter_events(tl, categories=["auth"]))
    dc = filter_events(tl, hosts=["DC-01"])
    assert dc and all(e.host == "DC-01" for e in dc)
    win = attack_window(tl)
    mid = win[0] + (win[1] - win[0]) / 2
    late = filter_events(tl, start=mid)
    assert late and all(e.ts >= mid for e in late)
    exfil = _det(dets, "TG-R5")
    assert {e.event_id for e in filter_events(tl, detection=exfil.id)} == set(exfil.event_ids)
    ip = node_id("IP", ground_truth["c2"]["ip"])
    assert all(ip in e.entities for e in filter_events(tl, entity=ip))
    # A grouped row overlapping the range is kept even if it started before it.
    g = group_repeats(tl)
    span = max(g, key=lambda e: e.count)
    inside = span.ts + (span.last_ts - span.ts) / 2
    assert span in filter_events(g, start=inside)


# =========================================================================== empty + benign + performance

def test_empty_database(tmp_path):
    store = GraphStore(tmp_path / "graph_db")
    try:
        assert load_timeline(store, []) == []
        v = build_view(store, [])
        assert not v.nodes and not v.edges
        assert G.entity_index(store) == []
        assert attack_window([]) is None and stage_summary([]) == []
    finally:
        store.close()


def test_benign_only_dataset_has_no_attack_path(benign):
    dets = load_detections(benign)
    assert dets == []
    assert load_timeline(benign, dets) == []
    assert not build_view(benign, dets).nodes
    host = next(r for r in G.entity_index(benign) if r["label"] == "Host")
    v = build_view(benign, dets, mode="entity", focus=node_id("Host", host["key"]))
    assert v.nodes and all(n.severity is None and not n.attack for n in v.nodes.values())
    nodes, edges = to_vis(v)
    assert all(n["borderWidth"] < 3 for n in nodes)
    assert not any(e["dashes"] for e in edges)


def test_performance_on_demo_dataset(inv, ground_truth):
    """Budgets are ~10x the measured times, so the demo stays snappy even on a slow laptop."""
    store, dets, _ = inv

    def timed(fn):
        t = time.perf_counter()
        fn()
        return time.perf_counter() - t

    t_tl = timed(lambda: load_timeline(store, dets))
    tl = load_timeline(store, dets)
    sm = stage_map(tl)
    t_attack = timed(lambda: build_view(store, dets, stage_of=sm))
    t_ctx = timed(lambda: build_view(store, dets, include_context=True, include_events=True,
                                     include_detection_nodes=True, stage_of=sm))
    t_entity = timed(lambda: build_view(store, dets, mode="entity", focus=node_id("Host", "DC-01")))
    t_details = timed(lambda: node_details(store, node_id("Host", ground_truth["victim_host"]), dets))
    t_render = timed(lambda: to_vis(build_view(store, dets, stage_of=sm).compact()))
    assert t_tl < 1.0, t_tl
    assert t_attack < 1.5, t_attack
    assert t_ctx < 3.0, t_ctx
    assert t_entity < 1.0, t_entity
    assert t_details < 1.0, t_details
    assert t_render < 2.0, t_render
