"""Control checks: suspicious-looking but legitimate activity the rules did NOT flag.

Each check measures, in Cypher, the same quantity a rule thresholds on, but
for activity outside any detection, and reports the measured value next to
the threshold. This demonstrates precision with live numbers rather than a
claim: e.g. "admins logged on to at most 2 servers within 60 min from their
own workstations (lateral-movement threshold: 3)".

Thresholds are read from the rule instances, so a control can never drift
from the rule it explains.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from threatgraph.db.store import GraphStore
from threatgraph.detection.models import Detection
from threatgraph.detection.rules import (
    OFFICE_APPS, SUSPICIOUS_CHILDREN, BruteForceThenSuccess, C2Beaconing, DataExfiltration, LateralMovement,
)


@dataclass
class ControlCheck:
    name: str
    activity: str
    why_it_looks_suspicious: str
    measured: str
    threshold: str
    flagged: bool
    sample_event_ids: list[str] = field(default_factory=list)
    cypher: str = ""
    params: dict[str, Any] = field(default_factory=dict)
    observations: int = 0


ADMIN_PROCESSES = """
MATCH (parent:Process)-[:SPAWNED]->(p:Process)
WHERE p.name IN $interpreters AND NOT parent.name IN $parent_apps
MATCH (e:Event)-[:CREATED]->(p)
RETURN parent.name AS parent, p.name AS name, p.user AS user, p.command_line AS cmd, e.id AS event_id
ORDER BY e.ts"""

ADMIN_LOGONS = """
MATCH (e:Event {type: 'logon_success'})-[:BY_USER]->(u:User), (e)-[:FROM_IP]->(ip:IP)
WHERE e.logon_type IN $logon_types
  AND EXISTS { MATCH (:Event {type: 'special_privileges'})-[:BY_USER]->(u) }
MATCH (e2:Event {type: 'logon_success'})-[:BY_USER]->(u), (e2)-[:FROM_IP]->(ip), (e2)-[:ON_HOST]->(h:Host)
WHERE e2.logon_type IN $logon_types AND e2.ts >= e.ts AND e2.ts <= e.ts + duration({minutes: $window_minutes})
WITH u, ip, e, collect(DISTINCT h.name) AS hosts, collect(DISTINCT e2.id) AS ids
RETURN u.name AS user, ip.address AS src_ip, max(size(hosts)) AS max_hosts, count(DISTINCT e) AS logons,
       collect(ids)[0] AS sample_ids"""

INTERNAL_TRANSFERS = """
MATCH (h:Host)-[c:CONNECTED_TO]->(ip:IP)
WHERE ip.is_internal = true AND c.bytes_out >= $min_bytes_out
OPTIONAL MATCH (dst:Host)-[:HAS_IP]->(ip)
RETURN h.name AS src, ip.address AS ip, collect(DISTINCT dst.name) AS dst_hosts, c.bytes_out AS bytes_out,
       c.event_ids[0..3] AS sample_ids"""

FAILED_LOGONS = """
MATCH (f:Event {type: 'logon_failure'})-[:ON_HOST]->(h:Host), (f)-[:BY_USER]->(u:User)
OPTIONAL MATCH (f)-[:FROM_IP]->(ip:IP)
WITH coalesce(ip.address, 'local console') AS src, h, collect(f.id) AS ids, count(f) AS n
RETURN src, h.name AS host, n, ids[0..3] AS sample_ids ORDER BY n DESC"""

REPEATED_EXTERNAL = """
MATCH (h:Host)-[c:CONNECTED_TO]->(ip:IP)
WHERE ip.is_internal = false
OPTIONAL MATCH (d:Domain)-[:RESOLVES_TO]->(ip)
RETURN h.name AS host, ip.address AS ip, collect(DISTINCT d.name) AS domains, c.count AS n,
       c.event_ids[0..3] AS sample_ids
ORDER BY n DESC"""


def _flagged_pairs(detections: list[Detection], rule_id: str) -> set[tuple[str, str]]:
    return {(h, ip) for d in detections if d.rule_id == rule_id for h in d.hosts for ip in d.ips}


def run_controls(store: GraphStore, detections: list[Detection]) -> list[ControlCheck]:
    lat, brute, beacon, exfil = LateralMovement(), BruteForceThenSuccess(), C2Beaconing(), DataExfiltration()
    checks: list[ControlCheck] = []
    in_detections = {e for d in detections for e in d.event_ids}

    # 1. Administrative PowerShell / cmd launched from Explorer, not from a document.
    #    Processes already cited as evidence by any detection are excluded.
    p = {"interpreters": ["powershell.exe", "pwsh.exe", "cmd.exe"], "parent_apps": OFFICE_APPS}
    rows = [r for r in store.query(ADMIN_PROCESSES, p).rows if r["event_id"] not in in_detections]
    checks.append(ControlCheck(
        name="Administrative scripting", activity=f"{len(rows)} PowerShell/cmd launches by users and admins "
        f"({', '.join(sorted({r['user'] for r in rows if r['user']}))})",
        why_it_looks_suspicious="PowerShell and cmd.exe are common attacker tools.",
        measured=f"Parents: {', '.join(sorted({r['parent'] for r in rows}))}",
        threshold="Rule TG-R3 fires only when a document application spawns "
                  f"one of: {', '.join(SUSPICIOUS_CHILDREN[:4])}, ...",
        flagged=False, sample_event_ids=[r["event_id"] for r in rows[:3]], cypher=ADMIN_PROCESSES.strip(),
        params=p, observations=len(rows)))

    # 2. Admin accounts logging on to servers from their own workstations.
    p = {"logon_types": lat.params["logon_types"], "window_minutes": lat.params["window_minutes"]}
    flagged_lat = {(d.metrics.get("account"), ip) for d in detections if d.rule_id == "TG-R2" for ip in d.ips}
    rows = [r for r in store.query(ADMIN_LOGONS, p).rows if (r["user"], r["src_ip"]) not in flagged_lat]
    worst = max((r["max_hosts"] for r in rows), default=0)
    checks.append(ControlCheck(
        name="Admin server logons", activity="; ".join(f"{r['user']} from {r['src_ip']} ({r['logons']} logons)"
                                                      for r in rows),
        why_it_looks_suspicious="Privileged accounts authenticating to servers over the network.",
        measured=f"At most {worst} distinct host(s) within {lat.params['window_minutes']} min from one source",
        threshold=f"Lateral movement requires >= {lat.params['min_hosts']} hosts", flagged=False,
        sample_event_ids=[i for r in rows[:2] for i in r["sample_ids"][:2]], cypher=ADMIN_LOGONS.strip(),
        params=p, observations=sum(r["logons"] for r in rows)))

    # 3. Large internal transfers (backups).
    p = {"min_bytes_out": exfil.params["min_bytes_out"]}
    rows = store.query(INTERNAL_TRANSFERS, p).rows
    checks.append(ControlCheck(
        name="Large internal transfers",
        activity="; ".join(f"{r['src']} -> {', '.join(r['dst_hosts']) or r['ip']}: {r['bytes_out'] / 1e9:.1f} GB"
                           for r in rows) or "none",
        why_it_looks_suspicious="Multi-gigabyte uploads resemble exfiltration.",
        measured="Destination is internal (RFC 1918)",
        threshold="Exfiltration rule only considers external destinations", flagged=False,
        sample_event_ids=[i for r in rows for i in r["sample_ids"]], cypher=INTERNAL_TRANSFERS.strip(),
        params=p, observations=len(rows)))

    # 4. Failed logons that are not a brute-force burst.
    rows = store.query(FAILED_LOGONS).rows
    flagged_src = {(ip, h) for d in detections if d.rule_id == "TG-R1" for ip in d.ips for h in d.hosts}
    rows = [r for r in rows if (r["src"], r["host"]) not in flagged_src]
    worst = max((r["n"] for r in rows), default=0)
    checks.append(ControlCheck(
        name="Mistyped passwords", activity=f"{sum(r['n'] for r in rows)} failed logons across {len(rows)} "
                                            f"source/host pairs",
        why_it_looks_suspicious="Failed logons can indicate password guessing.",
        measured=f"At most {worst} failure(s) per source/host pair (local-console typos have no source IP)",
        threshold=f"Brute force requires >= {brute.params['min_failures']} failures from one IP within "
                  f"{brute.params['window_minutes']} min followed by a success", flagged=False,
        sample_event_ids=[i for r in rows[:2] for i in r["sample_ids"]], cypher=FAILED_LOGONS.strip(),
        observations=sum(r["n"] for r in rows)))

    # 5. Repeated connections to SaaS services.
    rows = store.query(REPEATED_EXTERNAL).rows
    flagged = _flagged_pairs(detections, "TG-R4") | _flagged_pairs(detections, "TG-R5")
    rows = [r for r in rows if (r["host"], r["ip"]) not in flagged]
    top = rows[0] if rows else None
    checks.append(ControlCheck(
        name="Routine SaaS traffic",
        activity=f"{sum(r['n'] for r in rows)} connections to {len({r['ip'] for r in rows})} external services",
        why_it_looks_suspicious="Hosts repeatedly contacting the same external servers.",
        measured=(f"Busiest pair: {top['host']} -> {', '.join(top['domains']) or top['ip']} with {top['n']} "
                  f"connections" if top else "no external traffic"),
        threshold=f"Beaconing requires >= {beacon.params['min_connections']} connections at a regular interval "
                  f"(CV <= {beacon.params['max_cv']})", flagged=False,
        sample_event_ids=list(top["sample_ids"]) if top else [], cypher=REPEATED_EXTERNAL.strip(),
        observations=sum(r["n"] for r in rows)))
    return checks
