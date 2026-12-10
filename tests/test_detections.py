"""Detection engine: positive (attack) and negative (benign / near-miss) scenarios per rule."""

from __future__ import annotations

import random

import pytest

from scenario import Scenario
from threatgraph.data.generator import generate
from threatgraph.db import GraphStore
from threatgraph.detection.controls import run_controls
from threatgraph.detection.engine import load_detections, run_detections
from threatgraph.detection.models import Detection
from threatgraph.detection.rules import (
    BlastRadius, BruteForceThenSuccess, C2Beaconing, DataExfiltration, LateralMovement, Rule, RunContext,
    SuspiciousProcessChain, default_rules,
)
from threatgraph.ingest.loader import ingest_directory
from datetime import datetime, timezone

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def by_rule(dets: list[Detection], rule_id: str) -> list[Detection]:
    return [d for d in dets if d.rule_id == rule_id]


def evaluate(rule: Rule, store: GraphStore) -> list[Detection]:
    return rule.evaluate(store, RunContext(detected_at=NOW))


@pytest.fixture(scope="module")
def attack(loaded):
    store, _ = loaded
    return store, run_detections(store, now=NOW)


@pytest.fixture(scope="module")
def benign(tmp_path_factory):
    d = tmp_path_factory.mktemp("benign")
    generate(d / "logs", include_attack=False)
    store = GraphStore(d / "graph_db")
    ingest_directory(store, d / "logs")
    yield store, run_detections(store, now=NOW)
    store.close()


# ============================================================ whole-engine behaviour

def test_attack_dataset_triggers_each_rule_exactly_once(attack):
    _, res = attack
    assert res.ok, res.errors
    assert res.per_rule == {"TG-R1": 1, "TG-R2": 1, "TG-R3": 1, "TG-R4": 1, "TG-R5": 1, "TG-R6": 1}


def test_benign_dataset_triggers_nothing(benign):
    """The benign baseline includes admin PowerShell, admin server logons, a 9.5 GB internal
    backup, password typos and hundreds of SaaS connections."""
    _, res = benign
    assert res.ok and res.detections == []


def test_every_detection_has_required_fields(attack):
    store, res = attack
    for d in res.detections:
        assert d.id and d.rule_id and d.severity in {"critical", "high", "medium", "low"}
        assert d.description and d.explanation and d.title
        assert d.cypher.lstrip().upper().startswith("MATCH") and isinstance(d.params, dict)
        assert d.detected_at == NOW and d.first_seen and d.last_seen and d.first_seen <= d.last_seen
        assert d.event_ids and d.direct_evidence and d.inferred_evidence
        assert d.hosts, d.id
        assert d.users or d.ips, d.id
        assert d.origin == "rule"


def test_every_cited_event_exists_and_is_linked(attack):
    store, res = attack
    for d in res.detections:
        n = store.query("UNWIND $ids AS id MATCH (e:Event {id: id}) RETURN count(e) AS n", {"ids": d.event_ids}).scalar()
        assert n == len(d.event_ids), d.id
        linked = store.query("MATCH (:Detection {id: $id})-[:EVIDENCE]->(e:Event) RETURN count(e) AS n",
                             {"id": d.id}).scalar()
        assert linked == len(d.event_ids), d.id


def test_stored_cypher_reproduces_findings_read_only(attack):
    """Anyone can re-run the exact stored query + params through the read-only guard."""
    store, res = attack
    for d in load_detections(store):
        rows = store.read(d.cypher, d.params).rows
        assert rows, f"{d.id}: stored query returned nothing"


def test_detection_ids_stable_and_rerun_idempotent(attack):
    store, res = attack
    again = run_detections(store, now=NOW)
    assert [d.id for d in again.detections] == [d.id for d in res.detections]
    assert store.query("MATCH (d:Detection) RETURN count(d) AS n").scalar() == len(res.detections)
    assert store.query("MATCH (r:DetectionRun) RETURN count(r) AS n").scalar() == 1


def test_round_trip_through_graph(attack):
    store, res = attack
    loaded = {d.id: d for d in load_detections(store)}
    for d in res.detections:
        g = loaded[d.id]
        assert (g.title, g.severity, g.event_ids, g.params, g.direct_evidence, g.inferred_evidence) == \
               (d.title, d.severity, d.event_ids, d.params, d.direct_evidence, d.inferred_evidence)


def test_failing_rule_is_isolated(tmp_path, attack):
    store, _ = attack

    class Broken(Rule):
        def evaluate(self, store, ctx):
            raise RuntimeError("boom")

    broken = Broken("TG-X", "X", "broken", [], "", "MATCH (n) RETURN n", {})
    res = run_detections(store, rules=[broken, BruteForceThenSuccess()], now=NOW)
    assert "TG-X" in res.errors and res.per_rule["TG-R1"] == 1
    run_detections(store, now=NOW)  # restore full results for later tests


def test_detections_are_rule_origin_only():
    with pytest.raises(ValueError):
        Detection(id="x", rule_id="r", rule_name="n", title="t", severity="high", mitre=[], description="d",
                  explanation="e", cypher="MATCH", params={}, detected_at=NOW, first_seen=None, last_seen=None,
                  origin="ai")


# ============================================================ R1 brute force

def test_r1_positive_spray_on_attack(attack, ground_truth):
    d = by_rule(attack[1].detections, "TG-R1")[0]
    assert d.metrics["compromised_account"] == ground_truth["compromised_admin"]
    assert d.ips == [ground_truth["victim_ip"]] and d.hosts == ["DC-01"]
    assert d.severity == "critical" and d.metrics["privileged"] and "spray" in d.title.lower()
    assert d.metrics["failures"] == 14


def _brute(s: Scenario, failures: int, gap_s: int, users=("svc-a",), success_after=60, success_user="svc-a"):
    for i in range(failures):
        s.logon(i * gap_s, "DC-01", users[i % len(users)], ip="10.0.0.9", ok=False)
    s.logon(failures * gap_s + success_after, "DC-01", success_user, ip="10.0.0.9")
    return s


def test_r1_positive_minimal_brute_force(tmp_path):
    store = _brute(Scenario(), 6, 10).load(tmp_path)
    try:
        dets = evaluate(BruteForceThenSuccess(), store)
        assert len(dets) == 1 and dets[0].title.startswith("Brute force") and dets[0].severity == "high"
    finally:
        store.close()


@pytest.mark.parametrize("failures,gap_s,success_after,why", [
    (4, 10, 60, "below failure threshold"),
    (6, 10, 3600, "success outside the 30-minute window"),
    (6, 600, 60, "failures spread over an hour: only some inside the window"),
])
def test_r1_negative(tmp_path, failures, gap_s, success_after, why):
    store = _brute(Scenario(), failures, gap_s, success_after=success_after).load(tmp_path)
    try:
        assert evaluate(BruteForceThenSuccess(), store) == [], why
    finally:
        store.close()


def test_r1_negative_failures_without_success(tmp_path):
    s = Scenario()
    for i in range(20):
        s.logon(i * 5, "DC-01", "svc-a", ip="10.0.0.9", ok=False)
    store = s.load(tmp_path)
    try:
        assert evaluate(BruteForceThenSuccess(), store) == []
    finally:
        store.close()


# ============================================================ R2 lateral movement

def test_r2_positive_on_attack(attack, ground_truth):
    d = by_rule(attack[1].detections, "TG-R2")[0]
    assert d.metrics["account"] == ground_truth["compromised_admin"]
    assert {"DC-01", "FS-01", "SQL-01"} <= set(d.hosts) and d.ips == [ground_truth["victim_ip"]]
    assert d.metrics["prior_logons_from_source"] == 0 and d.severity == "critical"
    assert "psexesvc.exe" in d.processes


@pytest.mark.parametrize("hosts,spacing_min,expect", [
    (3, 10, 1),     # 3 hosts in 20 min -> detect
    (2, 10, 0),     # only 2 hosts
    (3, 45, 0),     # 3 hosts but spread over 90 min (> 60 min window)
])
def test_r2_thresholds(tmp_path, hosts, spacing_min, expect):
    s = Scenario()
    for i in range(hosts):
        s.logon(i * spacing_min * 60, f"SRV-{i}", "adm-x", ip="10.0.0.50")
    store = s.load(tmp_path)
    try:
        assert len(evaluate(LateralMovement(), store)) == expect
    finally:
        store.close()


def test_r2_negative_interactive_logons_not_counted(tmp_path):
    s = Scenario()
    for i in range(4):
        s.logon(i * 60, f"WS-{i}", "user1", ip="10.0.0.50", logon_type=2)
    store = s.load(tmp_path)
    try:
        assert evaluate(LateralMovement(), store) == []
    finally:
        store.close()


# ============================================================ R3 process chain

def test_r3_positive_on_attack(attack, ground_truth):
    d = by_rule(attack[1].detections, "TG-R3")[0]
    assert d.hosts == [ground_truth["victim_host"]] and d.users == [ground_truth["victim_user"]]
    assert {"winword.exe", "powershell.exe", "updsvc.exe", "rundll32.exe"} <= set(d.processes)
    assert d.severity == "critical" and d.metrics["credential_dump"]
    assert ground_truth["c2"]["domain"] in d.domains   # IOC from the DECODED command
    assert any("Decoded -EncodedCommand" in x for x in d.direct_evidence)


@pytest.mark.parametrize("parent,child,expect", [
    ("C:\\Office\\WINWORD.EXE", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", 1),
    ("C:\\Office\\EXCEL.EXE", "C:\\Windows\\System32\\cmd.exe", 1),
    ("C:\\Windows\\explorer.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", 0),
    ("C:\\Office\\WINWORD.EXE", "C:\\Windows\\splwow64.exe", 0),   # Word printing helper: benign child
])
def test_r3_parent_child_pairs(tmp_path, parent, child, expect):
    s = Scenario()
    s.process(0, "WS-1", "u1", "{P}", parent, parent_guid="{GP}", parent_image="C:\\Windows\\explorer.exe")
    s.process(5, "WS-1", "u1", "{C}", child, "-File x.ps1", parent_guid="{P}", parent_image=parent)
    store = s.load(tmp_path)
    try:
        dets = evaluate(SuspiciousProcessChain(), store)
        assert len(dets) == expect
        if dets:
            assert dets[0].severity == "high"  # no credential-dump indicator
    finally:
        store.close()


# ============================================================ R4 beaconing

def test_r4_positive_on_attack(attack, ground_truth):
    d = by_rule(attack[1].detections, "TG-R4")[0]
    assert d.hosts == [ground_truth["victim_host"]] and d.ips == [ground_truth["c2"]["ip"]]
    assert d.domains == [ground_truth["c2"]["domain"]]
    assert 240 <= d.metrics["median_interval_s"] <= 360 and d.metrics["cv"] < 0.35


def _beacons(s: Scenario, n: int, gap, dst="203.0.113.9", bytes_out=500):
    t = 0.0
    for _ in range(n):
        s.conn(t, "WS-1", "10.0.0.5", dst, bytes_out=bytes_out)
        t += gap() if callable(gap) else gap
    return s


@pytest.mark.parametrize("n,gap,dst,bytes_out,expect,why", [
    (30, 300, "203.0.113.9", 500, 1, "regular small external connections"),
    (10, 300, "203.0.113.9", 500, 0, "too few connections"),
    (30, 300, "10.0.0.9", 500, 0, "internal destination"),
    (30, 300, "203.0.113.9", 50_000_000, 0, "large payloads: bulk transfer, not check-ins"),
])
def test_r4_cases(tmp_path, n, gap, dst, bytes_out, expect, why):
    store = _beacons(Scenario(), n, gap, dst, bytes_out).load(tmp_path)
    try:
        assert len(evaluate(C2Beaconing(), store)) == expect, why
    finally:
        store.close()


def test_r4_negative_irregular_human_traffic(tmp_path):
    rng = random.Random(4)
    store = _beacons(Scenario(), 40, lambda: rng.choice([5, 20, 60, 900, 2400])).load(tmp_path)
    try:
        assert evaluate(C2Beaconing(), store) == []
    finally:
        store.close()


def test_r4_process_attribution_is_never_stated_as_observed(attack):
    d = by_rule(attack[1].detections, "TG-R4")[0]
    for line in d.direct_evidence:
        low = line.lower()
        assert "initiated" not in low and "generated" not in low and "caused" not in low
    assert any("powershell.exe" in x and "contains" in x for x in d.direct_evidence)
    assert any("Not directly observed" in x for x in d.inferred_evidence)
    # The implant has no textual link to the C2: only a timing candidate, never in processes.
    assert "updsvc.exe" not in d.processes
    assert any("Timing-only candidate" in x and "updsvc.exe" in x for x in d.inferred_evidence)


# ============================================================ R5 exfiltration

def test_r5_positive_on_attack(attack, ground_truth):
    d = by_rule(attack[1].detections, "TG-R5")[0]
    assert d.hosts == [ground_truth["exfil"]["host"]] and d.ips == [ground_truth["exfil"]["ip"]]
    assert d.metrics["bytes_out"] > 2e9 and d.severity == "critical"
    assert {"rclone.exe", "7z.exe"} <= set(d.processes)
    assert any("rclone.exe" in x and "Not directly observed" in x for x in d.inferred_evidence)


@pytest.mark.parametrize("dst,total_out,bytes_in,expect,why", [
    ("198.51.100.9", 600e6, 1e6, 1, "large upload to external"),
    ("10.0.0.20", 6e9, 1e6, 0, "internal destination (backup)"),
    ("198.51.100.9", 100e6, 1e6, 0, "below volume threshold"),
    ("198.51.100.9", 600e6, 400e6, 0, "not upload-heavy (sync / download traffic)"),
])
def test_r5_cases(tmp_path, dst, total_out, bytes_in, expect, why):
    s = Scenario()
    for i in range(3):
        s.conn(i * 60, "SRV-1", "10.0.0.30", dst, bytes_out=total_out / 3, bytes_in=bytes_in / 3)
    store = s.load(tmp_path)
    try:
        dets = evaluate(DataExfiltration(), store)
        assert len(dets) == expect, why
        if dets:
            assert dets[0].severity == "high"          # < 1 GB
            assert dets[0].processes == []             # no process evidence -> none claimed
    finally:
        store.close()


# ============================================================ R6 blast radius

def test_r6_positive_on_attack(attack, ground_truth):
    d = by_rule(attack[1].detections, "TG-R6")[0]
    m = d.metrics
    assert m["seed_hosts"] == [ground_truth["victim_host"]]
    assert m["accounts"] == [ground_truth["compromised_admin"]]
    assert set(m["accessed_hosts"]) == set(ground_truth["lateral_targets"])
    assert set(m["flagged_external"]) == {ground_truth["c2"]["ip"], ground_truth["exfil"]["ip"]}
    assert ground_truth["compromised_admin"] in m["cached_credential_users"]
    # C2/exfil destinations are never described as logon sources.
    assert ground_truth["c2"]["ip"] not in d.direct_evidence[0]


def test_r6_separates_owner_activity_from_attacker_access(attack):
    """adm-jchen's own logons from WS-003 after the compromise must not count as attacker access."""
    d = by_rule(attack[1].detections, "TG-R6")[0]
    admin_ws_ip = "10.10.1.103"
    assert not any(admin_ws_ip in x for x in d.direct_evidence)
    assert any(admin_ws_ip in x and "Verify" in x for x in d.inferred_evidence)


def test_r6_negative_without_seeds(benign):
    store, _ = benign
    assert BlastRadius().evaluate(store, RunContext(detected_at=NOW)) == []


# ============================================================ controls

def test_controls_show_legitimate_activity_unflagged(attack):
    store, res = attack
    checks = {c.name: c for c in run_controls(store, res.detections)}
    assert set(checks) == {"Administrative scripting", "Admin server logons", "Large internal transfers",
                           "Mistyped passwords", "Routine SaaS traffic"}
    assert all(not c.flagged and c.observations > 0 for c in checks.values())
    assert "At most 1 distinct host" in checks["Admin server logons"].measured
    assert "9.5 GB" in checks["Large internal transfers"].activity


def test_controls_exclude_attack_evidence(attack):
    store, res = attack
    admin = next(c for c in run_controls(store, res.detections) if c.name == "Administrative scripting")
    assert "updsvc.exe" not in admin.measured and "psexesvc.exe" not in admin.measured
    cited = {e for d in res.detections for e in d.event_ids}
    assert not set(admin.sample_event_ids) & cited


def test_controls_queries_are_read_only(attack):
    store, res = attack
    for c in run_controls(store, res.detections):
        store.read(c.cypher, c.params)
