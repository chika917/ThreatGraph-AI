"""The embedded intrusion must be reconstructable purely by Cypher traversal.

Ground truth supplies only the *expected* values to assert against; every
answer comes from querying the ingested graph.
"""

import base64
import re
import statistics

import pytest


@pytest.fixture(scope="module")
def g(loaded):
    store, _ = loaded
    return lambda cypher, **p: store.query(cypher, p).rows


@pytest.fixture(scope="module")
def gt(ground_truth):
    return ground_truth


def test_all_attack_events_are_in_the_graph(g, gt):
    ids = [i for s in gt["stages"].values() for i in s["event_ids"]]
    found = g("UNWIND $ids AS id MATCH (e:Event {id: id}) RETURN count(e) AS n", ids=ids)[0]["n"]
    assert found == len(ids)


def test_phishing_to_implant_process_chain(g, gt):
    rows = g("""
        MATCH path = (o:Process {name: 'outlook.exe'})-[:SPAWNED*1..4]->(i:Process {name: 'updsvc.exe'})
        WHERE (i)-[:RAN_ON]->(:Host {name: $host})
        RETURN [n IN nodes(path) | n.name] AS chain""", host=gt["victim_host"])
    assert rows and rows[0]["chain"] == ["outlook.exe", "winword.exe", "powershell.exe", "updsvc.exe"]


def test_victim_user_executed_the_chain(g, gt):
    rows = g("""
        MATCH (u:User {name: $user})-[:EXECUTED]->(p:Process)
        WHERE p.name IN ['winword.exe', 'powershell.exe', 'updsvc.exe'] AND p.host = $host
        RETURN collect(DISTINCT p.name) AS names""", user=gt["victim_user"], host=gt["victim_host"])
    assert set(rows[0]["names"]) == {"winword.exe", "powershell.exe", "updsvc.exe"}


def test_encoded_command_decodes_to_c2_from_graph(g, gt):
    cmd = g("""MATCH (:Process {name:'winword.exe'})-[:SPAWNED]->(p:Process {name:'powershell.exe'})
               RETURN p.command_line AS c""")[0]["c"]
    payload = re.search(r"-Enc (\S+)", cmd).group(1)
    assert gt["c2"]["domain"] in base64.b64decode(payload).decode("utf-16-le")


def test_c2_resolution_and_beaconing(g, gt):
    rows = g("""
        MATCH (h:Host {name: $host})-[:RESOLVED]->(d:Domain {name: $dom})-[:RESOLVES_TO]->(ip:IP {address: $ip}),
              (h)-[c:CONNECTED_TO]->(ip)
        RETURN c.count AS n, c.event_ids AS ids""", host=gt["victim_host"], dom=gt["c2"]["domain"], ip=gt["c2"]["ip"])
    assert rows and rows[0]["n"] >= 60
    # Beacon cadence computed from event timestamps in the graph.
    ts = [r["ts"] for r in g("""
        MATCH (e:Event {type:'network_connection'})-[:TO_IP]->(:IP {address: $ip})
        RETURN e.ts AS ts ORDER BY ts""", ip=gt["c2"]["ip"])]
    gaps = [(b - a).total_seconds() for a, b in zip(ts[1:], ts[2:])]  # skip initial download
    assert 240 <= statistics.median(gaps) <= 360
    assert statistics.pstdev(gaps) < 60


def test_implant_spawned_discovery_and_lsass_dump(g):
    rows = g("""MATCH (:Process {name:'updsvc.exe'})-[:SPAWNED]->(c:Process)
                RETURN c.name AS name, c.command_line AS cmd""")
    names = {r["name"] for r in rows}
    assert {"cmd.exe", "rundll32.exe"} <= names
    assert any("comsvcs.dll" in r["cmd"] and "MiniDump" in r["cmd"] for r in rows)


def test_password_spray_then_success_from_victim_ip(g, gt):
    rows = g("""
        MATCH (ip:IP {address: $ip})-[a:AUTHENTICATED_TO]->(dc:Host {name: 'DC-01'})
        RETURN a.failure_count AS failed, a.success_count AS ok""", ip=gt["victim_ip"])
    assert rows[0]["failed"] >= 10 and rows[0]["ok"] >= 1
    order = g("""
        MATCH (e:Event)-[:FROM_IP]->(:IP {address: $ip}), (e)-[:ON_HOST]->(:Host {name: 'DC-01'})
        WHERE e.type IN ['logon_success', 'logon_failure']
        RETURN e.type AS t ORDER BY e.ts""", ip=gt["victim_ip"])
    first_success = [r["t"] for r in order].index("logon_success")
    assert first_success >= 10  # failures came first


def test_admin_credentials_were_cached_on_victim_host_before_dump(g, gt):
    rows = g("""
        MATCH (:User {name: $admin})-[r:LOGGED_INTO]->(:Host {name: $host})
        MATCH (d:Process {name: 'rundll32.exe'})<-[:CREATED]-(de:Event)
        WHERE d.command_line CONTAINS 'MiniDump'
        RETURN r.first_seen < de.ts AS before""", admin=gt["compromised_admin"], host=gt["victim_host"])
    assert rows and rows[0]["before"] is True


def test_lateral_movement_targets(g, gt):
    rows = g("""
        MATCH (e:Event {type: 'logon_success'})-[:BY_USER]->(:User {name: $admin}),
              (e)-[:FROM_IP]->(:IP {address: $ip}), (e)-[:ON_HOST]->(h:Host)
        RETURN collect(DISTINCT h.name) AS hosts""", admin=gt["compromised_admin"], ip=gt["victim_ip"])
    assert set(rows[0]["hosts"]) == set(gt["lateral_targets"])


def test_remote_execution_staging_and_exfil_tool_on_file_server(g, gt):
    rows = g("""
        MATCH path = (:Process {name: 'psexesvc.exe'})-[:SPAWNED*1..3]->(p:Process)
        WHERE (p)-[:RAN_ON]->(:Host {name: 'FS-01'})
        MATCH (u:User)-[:EXECUTED]->(p)
        RETURN p.name AS name, u.name AS user""")
    by_name = {r["name"]: r["user"] for r in rows}
    assert by_name.get("7z.exe") == gt["compromised_admin"]
    assert by_name.get("rclone.exe") == gt["compromised_admin"]


def test_exfiltration_volume(g, gt):
    rows = g("""
        MATCH (h:Host {name: $host})-[r:CONNECTED_TO]->(ip:IP {address: $ip}),
              (h)-[:RESOLVED]->(:Domain {name: $dom})-[:RESOLVES_TO]->(ip)
        RETURN r.bytes_out AS out, ip.is_internal AS internal""",
             host=gt["exfil"]["host"], ip=gt["exfil"]["ip"], dom=gt["exfil"]["domain"])
    assert rows and rows[0]["out"] > 1_000_000_000 and rows[0]["internal"] is False


def test_end_to_end_attack_path(g, gt):
    """Victim user -> workstation -> its IP -> file server -> exfil destination, in one pattern."""
    rows = g("""
        MATCH p = (u:User {name: $user})-[:LOGGED_INTO]->(ws:Host)-[:HAS_IP]->(src:IP)
                  -[a:AUTHENTICATED_TO]->(fs:Host)-[c:CONNECTED_TO]->(dst:IP {address: $exfil})
        RETURN [n IN nodes(p) | coalesce(n.name, n.address)] AS hops""",
             user=gt["victim_user"], exfil=gt["exfil"]["ip"])
    assert [gt["victim_user"], gt["victim_host"], gt["victim_ip"], "FS-01", gt["exfil"]["ip"]] in \
        [r["hops"] for r in rows]


def test_shortest_path_from_victim_ip_to_exfil(g, gt):
    rows = g("""
        MATCH p = SHORTEST 1 (a:IP {address: $src})-[:AUTHENTICATED_TO|CONNECTED_TO]->+(b:IP {address: $dst})
        RETURN [n IN nodes(p) | coalesce(n.name, n.address)] AS hops""",
             src=gt["victim_ip"], dst=gt["exfil"]["ip"])
    assert rows[0]["hops"] == [gt["victim_ip"], "FS-01", gt["exfil"]["ip"]]


def test_stage_chronology_from_graph(g, gt):
    """First timestamp of each stage, each answered by its own graph query."""
    q = {
        "phish": "MATCH (:Process {name:'outlook.exe'})-[:SPAWNED]->(p:Process {name:'winword.exe'})<-[:CREATED]-(e) "
                 "WHERE p.command_line CONTAINS '.docm' RETURN min(e.ts) AS t",
        "powershell": "MATCH (p:Process {name:'powershell.exe'})<-[:CREATED]-(e) "
                      "WHERE p.command_line CONTAINS '-Enc' RETURN min(e.ts) AS t",
        "beacon": f"MATCH (e:Event)-[:TO_IP]->(:IP {{address:'{gt['c2']['ip']}'}}) RETURN min(e.ts) AS t",
        "discovery": "MATCH (:Process {name:'updsvc.exe'})-[:SPAWNED]->(p:Process {name:'cmd.exe'})<-[:CREATED]-(e) "
                     "RETURN min(e.ts) AS t",
        "spray": "MATCH (e:Event {type:'logon_failure'})-[:ON_HOST]->(:Host {name:'DC-01'}) "
                 f"WHERE (e)-[:FROM_IP]->(:IP {{address:'{gt['victim_ip']}'}}) RETURN min(e.ts) AS t",
        "dump": "MATCH (p:Process {name:'rundll32.exe'})<-[:CREATED]-(e) WHERE p.command_line CONTAINS 'MiniDump' "
                "RETURN min(e.ts) AS t",
        # Must filter on the admin account: mlopez's own benign file-share logons
        # also come from the victim IP (on day 1), and IP alone proves nothing.
        "lateral": "MATCH (e:Event {type:'logon_success'})-[:ON_HOST]->(h:Host) WHERE h.name IN ['FS-01','SQL-01'] "
                   f"AND (e)-[:FROM_IP]->(:IP {{address:'{gt['victim_ip']}'}}) "
                   f"AND (e)-[:BY_USER]->(:User {{name:'{gt['compromised_admin']}'}}) RETURN min(e.ts) AS t",
        "staging": "MATCH (p:Process {name:'7z.exe'})<-[:CREATED]-(e) RETURN min(e.ts) AS t",
        "exfil": f"MATCH (e:Event)-[:TO_IP]->(:IP {{address:'{gt['exfil']['ip']}'}}) RETURN min(e.ts) AS t",
    }
    times = [g(cypher)[0]["t"] for cypher in q.values()]
    assert None not in times
    assert times == sorted(times), dict(zip(q, times))


def test_benign_office_activity_is_not_on_the_attack_chain(g):
    """Ordinary WINWORD launches come from explorer and spawn nothing."""
    rows = g("""MATCH (:Process {name:'explorer.exe'})-[:SPAWNED]->(w:Process {name:'winword.exe'})
                OPTIONAL MATCH (w)-[:SPAWNED]->(c)
                RETURN count(DISTINCT w) AS words, count(c) AS children""")
    assert rows[0]["words"] > 0 and rows[0]["children"] == 0
