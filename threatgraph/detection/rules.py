"""The six detection rules.

Each rule's PRIMARY query is a single parameterized Cypher statement that
produces the finding; thresholds are named parameters stored with every
detection, so any finding can be reproduced exactly. Python only shapes the
rows into Detections and runs clearly labeled ENRICHMENT queries (context
such as corroborating processes), which never create a finding by
themselves.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from threatgraph.db.store import GraphStore
from threatgraph.detection.attribution import USER_WRITABLE, attribute, decode_encoded_command
from threatgraph.detection.models import Detection, detection_id, evidence_link


def ts(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC") if dt else "?"


def hms(dt: datetime) -> str:
    return dt.strftime("%H:%M:%S")


def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1000 or unit == "TB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.2f} {unit}"
        n /= 1000
    return str(n)


@dataclass
class RunContext:
    detected_at: datetime
    results: dict[str, list[Detection]] = field(default_factory=dict)


@dataclass
class Rule:
    rule_id: str
    code: str
    name: str
    mitre: list[str]
    description: str
    cypher: str
    params: dict[str, Any]

    def evaluate(self, store: GraphStore, ctx: RunContext) -> list[Detection]:
        raise NotImplementedError

    def _detection(self, ctx: RunContext, key: tuple, params: dict[str, Any] | None = None,
                   **kw: Any) -> Detection:
        """``params`` must be exactly what the primary query ran with (defaults to the rule's)."""
        return Detection(
            id=detection_id(self.code, *key), rule_id=self.rule_id, rule_name=self.name,
            mitre=list(self.mitre), description=self.description, cypher=self.cypher.strip(),
            params=dict(params if params is not None else self.params), detected_at=ctx.detected_at, **kw,
        )


# =========================================================================== 1
class BruteForceThenSuccess(Rule):
    """Many failed logons from one source to one host, then a success from it."""

    def __init__(self, min_failures: int = 5, window_minutes: int = 30, spray_min_accounts: int = 3):
        super().__init__(
            rule_id="TG-R1", code="BRUTE", name="Brute force / password spray followed by success",
            mitre=["T1110.003 Password Spraying", "T1110.001 Password Guessing", "T1078 Valid Accounts"],
            description="A single source IP produced repeated failed logons against a host and then "
                        "logged on successfully from the same IP within the window.",
            params={"min_failures": min_failures, "window_minutes": window_minutes,
                    "spray_min_accounts": spray_min_accounts},
            cypher="""
MATCH (s:Event {type: 'logon_success'})-[:FROM_IP]->(ip:IP),
      (s)-[:ON_HOST]->(h:Host), (s)-[:BY_USER]->(su:User)
MATCH (f:Event {type: 'logon_failure'})-[:FROM_IP]->(ip),
      (f)-[:ON_HOST]->(h), (f)-[:BY_USER]->(fu:User)
WHERE f.ts < s.ts AND f.ts >= s.ts - duration({minutes: $window_minutes})
WITH ip, h, s, su, f, fu ORDER BY f.ts
WITH ip, h, s, su, collect(f) AS fails, collect(DISTINCT fu.name) AS targeted
WHERE size(fails) >= $min_failures
OPTIONAL MATCH (p:Event {type: 'special_privileges'})-[:BY_USER]->(su), (p)-[:ON_HOST]->(h)
WHERE p.ts >= s.ts AND p.ts <= s.ts + duration({seconds: 60})
RETURN ip.address AS src_ip, h.name AS host, su.name AS user, s.id AS success_id, s.ts AS success_ts,
       [x IN fails | x.id] AS failure_ids, size(fails) AS failures, targeted,
       fails[0].ts AS first_failure_ts, fails[size(fails) - 1].ts AS last_failure_ts,
       collect(p.id) AS privilege_ids
ORDER BY success_ts""")

    def evaluate(self, store: GraphStore, ctx: RunContext) -> list[Detection]:
        out: dict[tuple, Detection] = {}
        for r in store.query(self.cypher, self.params).rows:
            key = (r["src_ip"], r["host"])
            if key in out:            # keep the first success after the burst
                continue
            spray = len(r["targeted"]) >= self.params["spray_min_accounts"]
            privileged = bool(r["privilege_ids"])
            kind = "Password spray" if spray else "Brute force"
            direct = [
                f"{r['failures']} failed logons from {r['src_ip']} to {r['host']} between "
                f"{hms(r['first_failure_ts'])} and {hms(r['last_failure_ts'])} UTC, targeting "
                f"{len(r['targeted'])} account(s): {', '.join(sorted(r['targeted']))}",
                f"{r['success_id']}: successful logon as {r['user']} from the same IP at {ts(r['success_ts'])}",
            ]
            if privileged:
                direct.append(f"{', '.join(r['privilege_ids'])}: special (admin) privileges assigned to "
                              f"{r['user']} on {r['host']} within 60 s of the logon")
            inferred = [f"The credentials for {r['user']} were probably obtained or guessed by whoever produced "
                        f"the failures: the success came from the same source IP. The logs cannot show who "
                        f"was at the keyboard."]
            out[key] = self._detection(
                ctx, key,
                title=f"{kind} from {r['src_ip']} then successful logon as {r['user']} on {r['host']}",
                severity="critical" if privileged else "high",
                explanation=(f"Triggered because {r['failures']} failed logons (threshold "
                             f"{self.params['min_failures']}) from {r['src_ip']} to {r['host']} occurred within "
                             f"{self.params['window_minutes']} minutes before a successful logon from the same IP"
                             f"{' that received admin privileges' if privileged else ''}. "
                             f"{len(r['targeted'])} distinct accounts were tried, so this is classified as "
                             f"{kind.lower()} (spray threshold: {self.params['spray_min_accounts']} accounts)."),
                first_seen=r["first_failure_ts"], last_seen=r["success_ts"],
                users=[r["user"]] + list(r["targeted"]), hosts=[r["host"]], ips=[r["src_ip"]],
                event_ids=r["failure_ids"] + [r["success_id"]] + list(r["privilege_ids"]),
                direct_evidence=direct, inferred_evidence=inferred,
                metrics={"failures": r["failures"], "accounts_targeted": len(r["targeted"]),
                         "privileged": privileged, "compromised_account": r["user"]},
            )
        return list(out.values())


# =========================================================================== 2
class LateralMovement(Rule):
    """One account, one source IP, network logons to many hosts in a short window."""

    CORROBORATE = """
UNWIND $logons AS lid
MATCH (l:Event {id: lid})-[:ON_HOST]->(h:Host), (l)-[:BY_USER]->(u:User)
MATCH (pe:Event {type: 'process_create'})-[:ON_HOST]->(h)
WHERE pe.ts >= l.ts AND pe.ts <= l.ts + duration({minutes: $corroborate_minutes})
  AND ((pe)-[:BY_USER]->(u) OR toLower(pe.image) ENDS WITH 'psexesvc.exe')
RETURN DISTINCT h.name AS host, pe.id AS event_id, pe.image AS image, pe.command_line AS cmd, pe.ts AS ts
ORDER BY ts"""

    BASELINE = """
MATCH (e:Event {type: 'logon_success'})-[:BY_USER]->(:User {name: $user}), (e)-[:FROM_IP]->(ip:IP)
WHERE e.ts < datetime($before)
RETURN ip.address AS ip, count(e) AS n ORDER BY n DESC"""

    PRIVS = """
UNWIND $logons AS lid
MATCH (l:Event {id: lid})-[:ON_HOST]->(h:Host), (l)-[:BY_USER]->(u:User)
MATCH (p:Event {type: 'special_privileges'})-[:BY_USER]->(u), (p)-[:ON_HOST]->(h)
WHERE p.ts >= l.ts AND p.ts <= l.ts + duration({seconds: 60})
RETURN DISTINCT h.name AS host, p.id AS event_id"""

    SOURCE_HOST = "MATCH (h:Host)-[:HAS_IP]->(:IP {address: $ip}) RETURN h.name AS host"

    def __init__(self, min_hosts: int = 3, window_minutes: int = 60, logon_types: tuple = (3, 10),
                 corroborate_minutes: int = 5):
        super().__init__(
            rule_id="TG-R2", code="LATERAL", name="Lateral movement",
            mitre=["T1021.002 SMB/Windows Admin Shares", "T1570 Lateral Tool Transfer", "T1078 Valid Accounts"],
            description="One account authenticated over the network from a single source IP to several "
                        "distinct hosts within a short window.",
            params={"min_hosts": min_hosts, "window_minutes": window_minutes, "logon_types": list(logon_types),
                    "corroborate_minutes": corroborate_minutes},
            cypher="""
MATCH (e:Event {type: 'logon_success'})-[:BY_USER]->(u:User), (e)-[:FROM_IP]->(ip:IP)
WHERE e.logon_type IN $logon_types
MATCH (e2:Event {type: 'logon_success'})-[:BY_USER]->(u), (e2)-[:FROM_IP]->(ip), (e2)-[:ON_HOST]->(h2:Host)
WHERE e2.logon_type IN $logon_types
  AND e2.ts >= e.ts AND e2.ts <= e.ts + duration({minutes: $window_minutes})
WITH u, ip, e, h2, e2 ORDER BY e2.ts
WITH u, ip, e, collect(DISTINCT h2.name) AS hosts, collect(DISTINCT e2.id) AS logon_ids, max(e2.ts) AS last
WHERE size(hosts) >= $min_hosts
RETURN u.name AS user, ip.address AS src_ip, e.ts AS first, last, hosts, logon_ids
ORDER BY size(hosts) DESC, first""")

    def evaluate(self, store: GraphStore, ctx: RunContext) -> list[Detection]:
        groups: dict[tuple, dict[str, Any]] = {}
        for r in store.query(self.cypher, self.params).rows:
            g = groups.setdefault((r["user"], r["src_ip"]),
                                  {"hosts": set(), "ids": set(), "first": r["first"], "last": r["last"]})
            g["hosts"].update(r["hosts"]); g["ids"].update(r["logon_ids"])
            g["first"] = min(g["first"], r["first"]); g["last"] = max(g["last"], r["last"])

        out = []
        for (user, src_ip), g in groups.items():
            logons = sorted(g["ids"])
            hosts = sorted(g["hosts"])
            corr = store.query(self.CORROBORATE, {"logons": logons,
                                                  "corroborate_minutes": self.params["corroborate_minutes"]}).rows
            privs = store.query(self.PRIVS, {"logons": logons}).rows
            baseline = store.query(self.BASELINE, {"user": user, "before": g["first"].isoformat()}).rows
            src_hosts = [r["host"] for r in store.query(self.SOURCE_HOST, {"ip": src_ip}).rows]
            prior_from_src = next((b["n"] for b in baseline if b["ip"] == src_ip), 0)

            direct = [f"{len(logons)} network logons as {user} from {src_ip} to {len(hosts)} hosts "
                      f"({', '.join(hosts)}) between {hms(g['first'])} and {hms(g['last'])} UTC"]
            if privs:
                direct.append(f"Admin privileges assigned to {user} on {', '.join(sorted({p['host'] for p in privs}))} "
                              f"({', '.join(p['event_id'] for p in privs)})")
            for c in corr:
                direct.append(f"{c['event_id']}: {c['image'].rsplit(chr(92), 1)[-1]} created on {c['host']} at "
                              f"{hms(c['ts'])} UTC")
            direct.append(f"Before this activity, {user} had {prior_from_src} successful logon(s) from {src_ip}"
                          + (f"; usual sources: {', '.join(f'{b['ip']} ({b['n']})' for b in baseline[:3])}"
                             if baseline else "; no earlier logons recorded"))

            inferred = []
            if src_hosts:
                inferred.append(f"{src_ip} is the address of {', '.join(src_hosts)} (from network/DNS telemetry), "
                                f"so the activity most likely originated there.")
            if corr:
                inferred.append(f"The processes listed were probably launched through these logons: they ran on the "
                                f"target within {self.params['corroborate_minutes']} min as {user} or via PsExec's "
                                f"service. Windows logs here carry no logon-session ID, so the link is by timing.")
            out.append(self._detection(
                ctx, (user, src_ip),
                title=f"{user} moved laterally from {src_ip} to {len(hosts)} hosts",
                severity="critical" if privs else "high",
                explanation=(f"Triggered because {user} authenticated from one source ({src_ip}) to {len(hosts)} "
                             f"distinct hosts within {self.params['window_minutes']} minutes (threshold: "
                             f"{self.params['min_hosts']} hosts, logon types {self.params['logon_types']}). "
                             f"{'Admin privileges were granted on the targets. ' if privs else ''}"
                             f"{'This source had never been used by this account before. ' if prior_from_src == 0 else ''}"),
                first_seen=g["first"], last_seen=g["last"],
                users=[user], hosts=hosts + src_hosts, ips=[src_ip],
                processes=[c["image"].rsplit("\\", 1)[-1].lower() for c in corr],
                event_ids=logons + [p["event_id"] for p in privs] + [c["event_id"] for c in corr],
                direct_evidence=direct, inferred_evidence=inferred,
                enrichment_cypher=[self.CORROBORATE.strip(), self.PRIVS.strip(), self.BASELINE.strip(),
                                   self.SOURCE_HOST],
                metrics={"distinct_hosts": len(hosts), "logons": len(logons), "privileged": bool(privs),
                         "prior_logons_from_source": prior_from_src, "account": user},
            ))
        return out


# =========================================================================== 3
OFFICE_APPS = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "mspub.exe",
               "acrord32.exe", "acrobat.exe"]
SUSPICIOUS_CHILDREN = ["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                       "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"]


class SuspiciousProcessChain(Rule):
    """An Office/PDF application spawned a script interpreter or LOLBin."""

    INDICATORS = [
        ("encoded_command", "PowerShell -EncodedCommand (obfuscated payload)",
         lambda c: decode_encoded_command(c) is not None),
        ("hidden_window", "Hidden window (-W Hidden)", lambda c: re.search(r"-w(indowstyle)?\s+hidden", c, re.I)),
        ("download_cradle", "Download cradle (DownloadString/IEX/Invoke-WebRequest)",
         lambda c: re.search(r"downloadstring|downloadfile|invoke-webrequest|\biex\b", c, re.I)),
        ("credential_dump", "LSASS memory dump (comsvcs.dll MiniDump)",
         lambda c: re.search(r"comsvcs\.dll.*minidump|procdump.*lsass", c, re.I)),
        ("discovery", "Account / domain discovery (whoami, net group, nltest)",
         lambda c: re.search(r"\bwhoami\b|net\s+group|nltest", c, re.I)),
        ("macro_document", "Macro-enabled document (.docm/.xlsm)", lambda c: re.search(r"\.(docm|xlsm|pptm)\b", c, re.I)),
    ]

    def __init__(self):
        super().__init__(
            rule_id="TG-R3", code="PROCCHAIN", name="Suspicious process execution chain",
            mitre=["T1566.001 Spearphishing Attachment", "T1204.002 Malicious File",
                   "T1059.001 PowerShell", "T1003.001 LSASS Memory"],
            description="A document-handling application spawned a script interpreter or living-off-the-land "
                        "binary. Descendant processes are analysed for further indicators.",
            params={"parent_apps": OFFICE_APPS, "suspicious_children": SUSPICIOUS_CHILDREN, "max_depth": 5},
            cypher="""
MATCH (parent:Process)-[:SPAWNED]->(child:Process)
WHERE parent.name IN $parent_apps AND child.name IN $suspicious_children
MATCH (ce:Event)-[:CREATED]->(child)
OPTIONAL MATCH (pe:Event)-[:CREATED]->(parent)
OPTIONAL MATCH (gp:Process)-[:SPAWNED]->(parent)
OPTIONAL MATCH (child)-[:SPAWNED*1..5]->(d:Process)
OPTIONAL MATCH (de:Event)-[:CREATED]->(d)
WITH parent, child, ce, pe, gp,
     collect(DISTINCT {name: d.name, image: d.image, cmd: d.command_line, event_id: de.id, ts: de.ts, user: d.user}) AS descendants
RETURN parent.name AS parent, parent.command_line AS parent_cmd, pe.id AS parent_event, pe.ts AS parent_ts,
       gp.name AS grandparent,
       child.name AS child, child.command_line AS child_cmd, child.guid AS child_guid,
       ce.id AS child_event, ce.ts AS ts, child.host AS host, child.user AS user, descendants
ORDER BY ts""")

    def evaluate(self, store: GraphStore, ctx: RunContext) -> list[Detection]:
        out = []
        for r in store.query(self.cypher, self.params).rows:
            desc = sorted([d for d in r["descendants"] if d.get("name")], key=lambda d: d["ts"])
            chain_cmds = [(r["parent"], r["parent_event"], r["parent_cmd"] or ""),
                          (r["child"], r["child_event"], r["child_cmd"] or "")] + \
                         [(d["name"], d["event_id"], d["cmd"] or "") for d in desc]
            found: dict[str, list[str]] = {}
            for name, eid, cmd in chain_cmds:
                for key, label, test in self.INDICATORS:
                    if test(cmd):
                        found.setdefault(label, []).append(f"{name} ({eid})")
            writable = [f"{d['name']} ({d['event_id']}): {d['image']}" for d in desc
                        if any(w in (d["image"] or "").lower() for w in USER_WRITABLE)]

            decoded = decode_encoded_command(r["child_cmd"])
            iocs = sorted(set(re.findall(r"https?://([a-z0-9.-]+)", decoded or "", re.I)))
            lineage = " -> ".join([x for x in (r["grandparent"], r["parent"], r["child"]) if x])
            direct = [f"{r['parent_event']}: {r['parent']} started"
                      + (f" with {r['parent_cmd']}" if r["parent_cmd"] else ""),
                      f"{r['child_event']}: {r['parent']} spawned {r['child']} on {r['host']} as {r['user']} "
                      f"at {ts(r['ts'])}"]
            if decoded:
                direct.append(f"Decoded -EncodedCommand payload of {r['child_event']}: {decoded}")
            for d in desc:
                direct.append(f"{d['event_id']}: descendant {d['name']} - {d['cmd']}")
            direct += [f"Indicator - {label}: {', '.join(where)}" for label, where in found.items()]
            if writable:
                direct.append("Executed from user-writable paths: " + "; ".join(writable))

            inferred = []
            if r["parent"] in ("winword.exe", "excel.exe", "powerpnt.exe") and r["grandparent"] == "outlook.exe":
                inferred.append(f"The document was most likely opened from an email attachment: {r['parent']} was "
                                f"launched by outlook.exe. Mail-gateway logs (not ingested) would confirm delivery.")
            if found.get("LSASS memory dump (comsvcs.dll MiniDump)"):
                inferred.append("Credentials of accounts with sessions on this host may have been exposed by the "
                                "LSASS dump; which accounts is not visible in process logs.")

            critical = bool(found.get("LSASS memory dump (comsvcs.dll MiniDump)"))
            out.append(self._detection(
                ctx, (r["child_guid"],),
                title=f"{r['parent']} spawned {r['child']} on {r['host']} ({len(desc)} descendant processes)",
                severity="critical" if critical else "high",
                explanation=(f"Triggered because {r['parent']} (a document application) spawned {r['child']} "
                             f"(a script interpreter/LOLBin) - lineage {lineage}. Document applications do not "
                             f"normally launch shells. Indicators found in the chain: "
                             f"{', '.join(found) if found else 'none beyond the parent/child pairing'}."),
                first_seen=r["parent_ts"] or r["ts"], last_seen=max([r["ts"]] + [d["ts"] for d in desc]),
                users=[r["user"]] + [d["user"] for d in desc], hosts=[r["host"]], domains=iocs,
                processes=[r["parent"], r["child"]] + [d["name"] for d in desc],
                event_ids=[r["parent_event"], r["child_event"]] + [d["event_id"] for d in desc],
                direct_evidence=direct, inferred_evidence=inferred,
                metrics={"descendants": len(desc), "indicators": sorted(found), "credential_dump": critical,
                         "iocs": iocs, "host": r["host"]},
                evidence_links=[evidence_link(
                    "observed", "COMMAND_LINE_NAMES", ("Process", r["child_guid"]), ("Domain", d),
                    r["child_event"], f"The decoded -EncodedCommand payload of {r['child_event']} contains "
                                      f"a URL on {d}.") for d in iocs],
            ))
        return out


# =========================================================================== 4
class C2Beaconing(Rule):
    """Many small, regularly spaced connections from a host to one external IP."""

    DNS_EVIDENCE = """
MATCH (de:Event {type: 'dns_query'})-[:ON_HOST]->(:Host {name: $host}), (de)-[:RESOLVED_TO]->(:IP {address: $ip})
MATCH (de)-[:QUERIED]->(d:Domain)
RETURN d.name AS domain, count(de) AS n, collect(de.id) AS ids"""

    def __init__(self, min_connections: int = 20, max_cv: float = 0.35, max_avg_bytes_out: int = 5000):
        super().__init__(
            rule_id="TG-R4", code="BEACON", name="C2 beaconing",
            mitre=["T1071.001 Web Protocols", "T1573 Encrypted Channel"],
            description="A host made many small connections to the same external IP at a near-constant "
                        "interval - the timing signature of malware checking in with a command server.",
            params={"min_connections": min_connections, "max_cv": max_cv, "max_avg_bytes_out": max_avg_bytes_out},
            cypher="""
MATCH (h:Host)-[c:CONNECTED_TO]->(ip:IP)
WHERE ip.is_internal = false AND c.count >= $min_connections
MATCH (e:Event {type: 'network_connection'})-[:ON_HOST]->(h), (e)-[:TO_IP]->(ip)
WITH h, ip, e ORDER BY e.ts
WITH h, ip, collect(e) AS evs
WITH h, ip, evs, [i IN range(1, size(evs) - 1) | duration.inSeconds(evs[i-1].ts, evs[i].ts).seconds] AS gaps
UNWIND gaps AS gap
WITH h, ip, evs, avg(gap) AS mean_gap, stDev(gap) AS sd_gap, percentileCont(gap, 0.5) AS median_gap
WITH h, ip, evs, mean_gap, sd_gap, median_gap, sd_gap / mean_gap AS cv,
     reduce(b = 0, x IN evs | b + x.bytes_out) / size(evs) AS avg_bytes_out
WHERE cv <= $max_cv AND avg_bytes_out <= $max_avg_bytes_out
RETURN h.name AS host, ip.address AS ip, size(evs) AS connections, mean_gap, median_gap, sd_gap, cv,
       avg_bytes_out, [x IN evs | x.id] AS event_ids, evs[0].ts AS first, evs[size(evs) - 1].ts AS last""")

    def evaluate(self, store: GraphStore, ctx: RunContext) -> list[Detection]:
        out = []
        for r in store.query(self.cypher, self.params).rows:
            dns = store.query(self.DNS_EVIDENCE, {"host": r["host"], "ip": r["ip"]}).rows
            domains = [d["domain"] for d in dns]
            dns_ids = [i for d in dns for i in d["ids"]]
            attr = attribute(store, r["host"], domains + [r["ip"]], r["first"],
                             before=timedelta(minutes=10), after=timedelta(minutes=10),
                             activity="the beaconing")
            direct = [f"{r['connections']} connections from {r['host']} to {r['ip']} between {hms(r['first'])} "
                      f"and {hms(r['last'])} UTC",
                      f"Interval: mean {r['mean_gap']:.0f}s, median {r['median_gap']:.0f}s, std-dev "
                      f"{r['sd_gap']:.0f}s (coefficient of variation {r['cv']:.2f})",
                      f"Average {r['avg_bytes_out']:.0f} bytes sent per connection"]
            for d in dns:
                direct.append(f"{r['host']} resolved {d['domain']} -> {r['ip']} {d['n']} time(s) (DNS log)")
            direct += attr.direct
            out.append(self._detection(
                ctx, (r["host"], r["ip"]),
                title=f"{r['host']} beaconing to {r['ip']}" + (f" ({', '.join(domains)})" if domains else "")
                      + f" every ~{r['median_gap'] / 60:.0f} min",
                severity="high",
                explanation=(f"Triggered because {r['host']} made {r['connections']} connections to external IP "
                             f"{r['ip']} (threshold {self.params['min_connections']}) at a near-constant interval "
                             f"(CV {r['cv']:.2f} <= {self.params['max_cv']}) with small payloads (avg "
                             f"{r['avg_bytes_out']:.0f} B <= {self.params['max_avg_bytes_out']} B). Human browsing "
                             f"is bursty; a fixed check-in rhythm is characteristic of malware."),
                first_seen=r["first"], last_seen=r["last"],
                users=attr.users, hosts=[r["host"]], ips=[r["ip"]], domains=domains, processes=attr.processes,
                event_ids=r["event_ids"] + dns_ids + attr.event_ids,
                direct_evidence=direct,
                inferred_evidence=attr.inferred or ["No process could be linked to this traffic from the "
                                                    "available logs."],
                enrichment_cypher=[self.DNS_EVIDENCE.strip()],
                metrics={"connections": r["connections"], "median_interval_s": round(r["median_gap"]),
                         "cv": round(r["cv"], 3), "avg_bytes_out": round(r["avg_bytes_out"])},
                evidence_links=attr.links,
            ))
        return out


# =========================================================================== 5
ARCHIVERS = ["7z.exe", "7za.exe", "rar.exe", "winrar.exe", "zip.exe", "tar.exe", "makecab.exe"]


class DataExfiltration(Rule):
    """Large outbound volume from a host to an external destination."""

    DNS_EVIDENCE = C2Beaconing.DNS_EVIDENCE

    STAGING = """
MATCH (p:Process)-[:RAN_ON]->(:Host {name: $host}), (e:Event)-[:CREATED]->(p)
WHERE p.name IN $archivers AND e.ts <= datetime($first) AND e.ts >= datetime($first) - duration({hours: 2})
OPTIONAL MATCH (u:User)-[:EXECUTED]->(p)
RETURN p.name AS name, p.command_line AS cmd, e.id AS event_id, e.ts AS ts, u.name AS user"""

    def __init__(self, min_bytes_out: int = 500_000_000, min_out_in_ratio: float = 10.0,
                 critical_bytes: int = 1_000_000_000):
        super().__init__(
            rule_id="TG-R5", code="EXFIL", name="Potential data exfiltration",
            mitre=["T1048 Exfiltration Over Alternative Protocol", "T1567.002 Exfiltration to Cloud Storage",
                   "T1560.001 Archive via Utility"],
            description="A host sent an unusually large, upload-heavy volume of data to an external "
                        "destination.",
            params={"min_bytes_out": min_bytes_out, "min_out_in_ratio": min_out_in_ratio,
                    "critical_bytes": critical_bytes, "archivers": ARCHIVERS},
            cypher="""
MATCH (h:Host)-[c:CONNECTED_TO]->(ip:IP)
WHERE ip.is_internal = false AND c.bytes_out >= $min_bytes_out
  AND c.bytes_out >= $min_out_in_ratio * c.bytes_in
MATCH (e:Event {type: 'network_connection'})-[:ON_HOST]->(h), (e)-[:TO_IP]->(ip)
WITH h, ip, e ORDER BY e.ts
WITH h, ip, collect(e) AS evs, sum(e.bytes_out) AS bytes_out, sum(e.bytes_in) AS bytes_in
RETURN h.name AS host, ip.address AS ip, bytes_out, bytes_in, size(evs) AS connections,
       [x IN evs | x.id] AS event_ids, evs[0].ts AS first, evs[size(evs) - 1].ts AS last""")

    def evaluate(self, store: GraphStore, ctx: RunContext) -> list[Detection]:
        out = []
        for r in store.query(self.cypher, self.params).rows:
            dns = store.query(self.DNS_EVIDENCE, {"host": r["host"], "ip": r["ip"]}).rows
            domains = [d["domain"] for d in dns]
            attr = attribute(store, r["host"], domains + [r["ip"]], r["first"],
                             before=timedelta(minutes=30), after=timedelta(minutes=5),
                             activity="the outbound transfer")
            staging = store.query(self.STAGING, {"host": r["host"], "first": r["first"].isoformat(),
                                                 "archivers": ARCHIVERS}).rows
            direct = [f"{r['host']} sent {human_bytes(r['bytes_out'])} to external IP {r['ip']} in "
                      f"{r['connections']} connection(s) between {hms(r['first'])} and {hms(r['last'])} UTC "
                      f"(received only {human_bytes(r['bytes_in'])})"]
            for d in dns:
                direct.append(f"{r['host']} resolved {d['domain']} -> {r['ip']} (DNS log: {', '.join(d['ids'])})")
            direct += attr.direct
            for s in staging:
                direct.append(f"{s['event_id']}: archiver {s['name']} ran on {r['host']} at {hms(s['ts'])} UTC"
                              f"{' as ' + s['user'] if s['user'] else ''} - {s['cmd']}")
            inferred = list(attr.inferred)
            if staging:
                inferred.append(f"Data was probably staged with {', '.join(sorted({s['name'] for s in staging}))} "
                                f"before transfer (archive created within 2 h before the upload). Whether the "
                                f"archive is what was sent is not visible in network logs.")
            critical = r["bytes_out"] >= self.params["critical_bytes"]
            out.append(self._detection(
                ctx, (r["host"], r["ip"]),
                title=f"{human_bytes(r['bytes_out'])} uploaded from {r['host']} to {r['ip']}"
                      + (f" ({', '.join(domains)})" if domains else ""),
                severity="critical" if critical else "high",
                explanation=(f"Triggered because {r['host']} sent {human_bytes(r['bytes_out'])} to an external "
                             f"address (threshold {human_bytes(self.params['min_bytes_out'])}) and the traffic was "
                             f"upload-heavy (out/in ratio {r['bytes_out'] / max(r['bytes_in'], 1):,.0f}x, threshold "
                             f"{self.params['min_out_in_ratio']:.0f}x). Internal destinations are excluded."),
                first_seen=min([r["first"]] + [s["ts"] for s in staging]), last_seen=r["last"],
                users=attr.users + [s["user"] for s in staging], hosts=[r["host"]], ips=[r["ip"]],
                domains=domains, processes=attr.processes + [s["name"] for s in staging],
                event_ids=r["event_ids"] + [i for d in dns for i in d["ids"]] + attr.event_ids
                          + [s["event_id"] for s in staging],
                direct_evidence=direct,
                inferred_evidence=inferred or ["No process could be linked to this transfer from the available logs."],
                enrichment_cypher=[self.DNS_EVIDENCE.strip(), self.STAGING.strip()],
                metrics={"bytes_out": r["bytes_out"], "bytes_in": r["bytes_in"], "connections": r["connections"]},
                evidence_links=attr.links,
            ))
        return out


# =========================================================================== 6
class BlastRadius(Rule):
    """What a confirmed compromise touched (direct) and could reach (inferred)."""

    ACCESS = """
UNWIND $accounts AS acct
MATCH (e:Event {type: 'logon_success'})-[:BY_USER]->(:User {name: acct}), (e)-[:ON_HOST]->(h:Host)
MATCH (e)-[:FROM_IP]->(ip:IP)
WHERE e.ts >= datetime($since)
OPTIONAL MATCH (src:Host)-[:HAS_IP]->(ip)
RETURN acct, h.name AS host, ip.address AS src_ip, collect(DISTINCT src.name) AS src_hosts, e.id AS event_id, e.ts AS ts
ORDER BY ts"""

    ACTIONS = """
UNWIND $accounts AS acct
MATCH (u:User {name: acct})-[:EXECUTED]->(p:Process)-[:RAN_ON]->(h:Host), (e:Event)-[:CREATED]->(p)
WHERE e.ts >= datetime($since) AND h.name IN $hosts
RETURN h.name AS host, p.name AS name, e.id AS event_id, e.ts AS ts ORDER BY ts"""

    # Cites only the interactive logons BEFORE the compromise: those are what support the
    # "credentials were cached there" inference. Later logons by the same user are not evidence of it.
    CACHED_CREDENTIALS = """
MATCH (u:User)-[:LOGGED_INTO]->(h:Host)
WHERE h.name IN $hosts
MATCH (e:Event {type: 'logon_success'})-[:BY_USER]->(u), (e)-[:ON_HOST]->(h)
WHERE e.ts < datetime($since) AND e.logon_type IN [2, 10, 11]
WITH u, h, e ORDER BY e.ts
RETURN u.name AS user, h.name AS host, min(e.ts) AS first, collect(e.id) AS ids"""

    def __init__(self):
        # Hop limit is fixed in the pattern (*1..4): Cypher cannot parameterize it.
        super().__init__(
            rule_id="TG-R6", code="BLAST", name="Attack blast radius",
            mitre=["TA0008 Lateral Movement", "TA0006 Credential Access", "TA0010 Exfiltration"],
            description="Starting from entities confirmed compromised by the other rules, traverses the graph "
                        "to separate what the attacker demonstrably accessed from what is reachable.",
            params={},
            cypher="""
MATCH (seed:Host) WHERE seed.name IN $seed_hosts
MATCH p = (seed)-[:HAS_IP|AUTHENTICATED_TO|CONNECTED_TO*1..4]->(x)
WHERE all(r IN relationships(p) WHERE r.last_seen >= datetime($since))
WITH x, min(length(p)) AS hops
RETURN labels(x)[0] AS kind, coalesce(x.name, x.address) AS entity, hops,
       CASE WHEN x:IP THEN x.is_internal ELSE true END AS internal
ORDER BY hops, entity""")

    def evaluate(self, store: GraphStore, ctx: RunContext) -> list[Detection]:
        brute = ctx.results.get("TG-R1", [])
        lateral = ctx.results.get("TG-R2", [])
        chains = ctx.results.get("TG-R3", [])
        beacons = ctx.results.get("TG-R4", [])
        exfil = ctx.results.get("TG-R5", [])
        seeds_from = brute + lateral + chains + beacons
        if not seeds_from:
            return []
        accounts = sorted({d.metrics["compromised_account"] for d in brute} | {d.metrics["account"] for d in lateral})
        seed_hosts = sorted({d.metrics["host"] for d in chains} | {h for d in beacons for h in d.hosts})
        since = min(d.first_seen for d in seeds_from if d.first_seen)
        flagged_external = {ip for d in beacons + exfil for ip in d.ips}

        access = store.query(self.ACCESS, {"accounts": accounts, "since": since.isoformat()}).rows
        # Logon SOURCES tied to the compromise: IPs the brute-force/lateral rules flagged as the
        # origin, plus addresses of the compromised hosts. Never C2/exfil destinations.
        compromised_ips = {ip for d in brute + lateral for ip in d.ips} | {
            r["src_ip"] for r in access if set(r["src_hosts"]) & set(seed_hosts)}
        confirmed = [r for r in access if r["src_ip"] in compromised_ips]
        unverified = [r for r in access if r["src_ip"] not in compromised_ips]
        accessed_hosts = sorted({r["host"] for r in confirmed})
        actions = store.query(self.ACTIONS, {"accounts": accounts, "since": since.isoformat(),
                                             "hosts": accessed_hosts}).rows
        reach_params = {"seed_hosts": seed_hosts, "since": since.isoformat()}
        reachable = store.query(self.cypher, reach_params).rows
        cached = store.query(self.CACHED_CREDENTIALS, {"hosts": seed_hosts, "since": since.isoformat()}).rows

        privileged = any(d.metrics.get("privileged") for d in brute + lateral)
        direct = [f"Compromised account(s) used from attacker-controlled source(s) "
                  f"({', '.join(sorted(compromised_ips))}): {', '.join(accounts)}"]
        for h in accessed_hosts:
            evs = [r["event_id"] for r in confirmed if r["host"] == h]
            direct.append(f"Accessed {h} as {', '.join(sorted({r['acct'] for r in confirmed if r['host'] == h}))} "
                          f"({', '.join(evs)})")
        for a in actions:
            direct.append(f"{a['event_id']}: {a['name']} executed on {a['host']} at {hms(a['ts'])} UTC")
        for d in beacons + exfil:
            direct.append(f"External contact flagged by {d.rule_id}: {d.title}")

        reach_internal = [r for r in reachable if r["kind"] == "Host" and r["entity"] not in accessed_hosts
                          and r["entity"] not in seed_hosts]
        reach_external = [r for r in reachable if r["kind"] == "IP" and r["internal"] is False
                          and r["entity"] not in flagged_external]
        inferred = []
        for c in cached:
            inferred.append(f"{c['user']} had an interactive/RDP session on {c['host']} at {ts(c['first'])}, before "
                            f"the compromise - their credentials were likely cached there and exposed to the "
                            f"credential dump.")
        if reach_internal:
            inferred.append("Reachable but not shown accessed by the attacker: "
                            + ", ".join(f"{r['entity']} ({r['hops']} hops)" for r in reach_internal))
        if reach_external:
            inferred.append("Other external destinations reachable from compromised hosts after the compromise "
                            "(not flagged by any rule): " + ", ".join(r["entity"] for r in reach_external[:10]))
        for r in unverified:
            inferred.append(f"{r['event_id']}: {r['acct']} logged on to {r['host']} from {r['src_ip']} - a source not "
                            f"tied to the compromise; may be the legitimate owner. Verify.")

        all_hosts = seed_hosts + accessed_hosts
        return [self._detection(
            ctx, tuple(accounts + seed_hosts), params=reach_params,
            title=f"Blast radius: {len(set(all_hosts))} hosts compromised or accessed, "
                  f"{len(flagged_external)} malicious external destinations",
            severity="critical" if privileged or accessed_hosts else "high",
            explanation=(f"Generated because other rules confirmed a compromise: initial host(s) "
                         f"{', '.join(seed_hosts) or 'none'}, compromised account(s) {', '.join(accounts) or 'none'}, "
                         f"first malicious activity {ts(since)}. 'Confirmed access' lists only logons by those "
                         f"accounts from compromise-linked sources after that time; everything else is reachability "
                         f"through the graph and is labeled inferred."),
            first_seen=since, last_seen=max(d.last_seen for d in seeds_from + exfil if d.last_seen),
            users=accounts + [c["user"] for c in cached], hosts=all_hosts,
            ips=sorted(compromised_ips | flagged_external),
            event_ids=[r["event_id"] for r in confirmed] + [a["event_id"] for a in actions]
                      + [i for c in cached for i in c["ids"]],
            direct_evidence=direct, inferred_evidence=inferred,
            enrichment_cypher=[self.ACCESS.strip(), self.ACTIONS.strip(), self.CACHED_CREDENTIALS.strip()],
            metrics={"seed_hosts": seed_hosts, "accounts": accounts, "accessed_hosts": accessed_hosts,
                     "reachable_hosts": [r["entity"] for r in reach_internal],
                     "flagged_external": sorted(flagged_external), "since": since.isoformat(),
                     "cached_credential_users": sorted({c["user"] for c in cached})},
        )]


def default_rules() -> list[Rule]:
    """Rules in execution order. BlastRadius must run last: it consumes the others' results."""
    return [BruteForceThenSuccess(), LateralMovement(), SuspiciousProcessChain(), C2Beaconing(),
            DataExfiltration(), BlastRadius()]
