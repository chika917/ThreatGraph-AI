"""Evidence-bounded process attribution for network findings.

Firewall/DNS logs record hosts and IPs, never processes. So a process can be
associated with network activity only through other evidence, and this
module labels each kind honestly:

  DIRECT    "PROC-000245: powershell.exe's decoded -EncodedCommand contains
             telemetry-sync.example.net"  -- a fact read from a logged event.
  INFERRED  "powershell.exe likely initiated the connections" -- a conclusion
             drawn from that fact plus timing; never stated as observed.

Processes with no textual link to the destination are offered only as
timing-based candidates, with an explicit caveat.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from threatgraph.db.store import GraphStore
from threatgraph.detection.models import evidence_link

PROCESSES_ON_HOST = """
MATCH (p:Process)-[:RAN_ON]->(:Host {name: $host})
MATCH (e:Event {type: 'process_create'})-[:CREATED]->(p)
WHERE e.ts >= datetime($start) AND e.ts <= datetime($end)
OPTIONAL MATCH (u:User)-[:EXECUTED]->(p)
RETURN p.guid AS guid, p.name AS name, p.image AS image, p.command_line AS cmd, e.id AS event_id, e.ts AS ts,
       u.name AS user
ORDER BY e.ts
"""

_ENC = re.compile(r"-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{16,})", re.IGNORECASE)
USER_WRITABLE = ("\\appdata\\", "\\temp\\", "\\users\\public\\", "\\programdata\\")


def decode_encoded_command(cmd: str | None) -> str | None:
    """Return the decoded PowerShell -EncodedCommand payload, if present and valid."""
    if not cmd:
        return None
    m = _ENC.search(cmd)
    if not m:
        return None
    try:
        return base64.b64decode(m.group(1), validate=True).decode("utf-16-le")
    except Exception:  # noqa: BLE001 - not a valid encoded command
        return None


def _fmt(ts: datetime) -> str:
    return ts.strftime("%H:%M:%S")


def _label_for(indicator: str) -> str:
    try:
        ipaddress.ip_address(indicator)
        return "IP"
    except ValueError:
        return "Domain"


@dataclass
class Attribution:
    direct: list[str] = field(default_factory=list)
    inferred: list[str] = field(default_factory=list)
    processes: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    event_ids: list[str] = field(default_factory=list)
    links: list[dict] = field(default_factory=list)      # structured form of direct/inferred, for the graph


def attribute(store: GraphStore, host: str, indicators: list[str], first_activity: datetime,
              before: timedelta, after: timedelta, activity: str) -> Attribution:
    """Find processes on ``host`` linked to ``indicators`` (domains / IPs).

    ``activity`` is a short noun phrase used in the statements, e.g.
    "the beaconing" or "the outbound transfer".
    """
    out = Attribution()
    rows = store.query(PROCESSES_ON_HOST, {
        "host": host,
        "start": (first_activity - before).isoformat(),
        "end": (first_activity + after).isoformat(),
    }).rows
    by_lower = {i.lower(): i for i in indicators if i}
    destinations = [i for i in by_lower.values() if _label_for(i) == "IP"]
    for r in rows:
        cmd = r["cmd"] or ""
        decoded = decode_encoded_command(cmd)
        hits_plain = [n for n in by_lower if n in cmd.lower()]
        hits_decoded = [n for n in by_lower if decoded and n in decoded.lower()] if not hits_plain else []
        delta = (r["ts"] - first_activity).total_seconds()
        when = f"{abs(delta):.0f}s {'before' if delta <= 0 else 'after'} the first connection"
        proc = ("Process", r["guid"])
        if hits_plain or hits_decoded:
            where = "command line" if hits_plain else "decoded -EncodedCommand payload"
            hits = [by_lower[n] for n in (hits_plain or hits_decoded)]
            out.direct.append(f"{r['event_id']}: {r['name']} on {host} (started {_fmt(r['ts'])} UTC, "
                              f"{when}) - its {where} contains {', '.join(hits)}")
            inferred = (f"{r['name']} ({r['event_id']}) likely initiated {activity}: its {where} names "
                        f"the destination and it started {when}. Not directly observed - network "
                        f"logs do not record which process opened a connection.")
            out.inferred.append(inferred)
            for h in hits:
                out.links.append(evidence_link("observed", "COMMAND_LINE_NAMES", proc, (_label_for(h), h),
                                               r["event_id"], f"The {where} of {r['event_id']} contains {h}."))
            for ip in destinations:
                out.links.append(evidence_link("inferred", "LIKELY_INITIATED", proc, ("IP", ip), r["event_id"],
                                               inferred))
            out.processes.append(r["name"])
            out.event_ids.append(r["event_id"])
            if r["user"]:
                out.users.append(r["user"])
        elif any(w in (r["image"] or "").lower() for w in USER_WRITABLE):
            text = (f"Timing-only candidate: {r['name']} ({r['event_id']}) started from a "
                    f"user-writable path ({r['image']}) {when}. No log links it to {activity}; "
                    f"treat as a lead, not evidence.")
            out.inferred.append(text)
            for ip in destinations:
                out.links.append(evidence_link("inferred", "TIMING_ONLY_CANDIDATE", proc, ("IP", ip),
                                               r["event_id"], text))
    return out
