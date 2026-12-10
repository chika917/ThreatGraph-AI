"""Parsers for the four supported log formats.

Design rules:
  * A bad record never aborts a file: it becomes a ``ParseIssue`` (with the
    raw text and a reason) and parsing continues with the next line.
  * Required fields are enforced per source; optional fields that are
    missing or placeholder values ("-", "") become ``None``.
  * The raw line is preserved exactly, so every graph event can be traced
    back to its source record.
  * Event IDs are stable across re-ingestion: ``<PREFIX>-<record id>`` when
    the record carries an ID, else a content hash of the raw line.
"""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from threatgraph.ingest.models import NormalizedEvent, ParseIssue, ParseResult


class RecordError(ValueError):
    """Raised by a record parser when a record cannot be normalized."""


# ------------------------------------------------------------------ field helpers

_PLACEHOLDERS = {"", "-", "null", "none", "n/a"}


def _blank(v: Any) -> bool:
    return v is None or (isinstance(v, str) and v.strip().lower() in _PLACEHOLDERS)


def parse_timestamp(value: Any) -> datetime:
    """Parse ISO-8601 (with or without 'Z'/offset) or Sysmon 'YYYY-MM-DD HH:MM:SS.fff'.

    Naive timestamps are treated as UTC, which is what Sysmon's UtcTime means.
    """
    if _blank(value) or not isinstance(value, str):
        raise RecordError("missing timestamp")
    try:
        ts = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise RecordError(f"invalid timestamp {value!r}") from exc
    return ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)


def norm_host(value: Any) -> str | None:
    """'ws-014.corp.local' -> 'WS-014'."""
    if _blank(value) or not isinstance(value, str):
        return None
    return value.strip().split(".")[0].upper() or None


def norm_user(value: Any, domain: Any = None) -> tuple[str | None, str | None]:
    """'CORP\\\\MLopez' -> ('mlopez', 'CORP'); 'user@corp.local' -> ('user', 'CORP')."""
    if _blank(value) or not isinstance(value, str):
        return None, None
    v = value.strip()
    dom = None if _blank(domain) else str(domain).strip().upper()
    if "\\" in v:
        dom, v = v.split("\\", 1)
        dom = dom.upper()
    elif "@" in v:
        v, d = v.split("@", 1)
        dom = dom or d.split(".")[0].upper()
    v = v.lower()
    return (v or None), dom


def norm_ip(value: Any, *, required: bool = False, name: str = "ip") -> str | None:
    if _blank(value):
        if required:
            raise RecordError(f"missing {name}")
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError as exc:
        if required:
            raise RecordError(f"invalid {name} {value!r}") from exc
        return None


def to_int(value: Any, *, required: bool = False, name: str = "value") -> int | None:
    if _blank(value):
        if required:
            raise RecordError(f"missing {name}")
        return None
    try:
        return int(str(value).strip())
    except ValueError as exc:
        if required:
            raise RecordError(f"non-numeric {name} {value!r}") from exc
        return None


def require_str(rec: dict[str, Any], key: str) -> str:
    v = rec.get(key)
    if _blank(v) or not isinstance(v, str):
        raise RecordError(f"missing {key}")
    return v.strip()


def make_event_id(prefix: str, record_id: Any, raw: str) -> str:
    rid = to_int(record_id)
    if rid is not None:
        return f"{prefix}-{rid:06d}"
    return f"{prefix}-H{hashlib.sha1(raw.encode('utf-8', 'replace')).hexdigest()[:12].upper()}"


def _load_json_object(raw: str) -> dict[str, Any]:
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RecordError(f"invalid JSON ({exc.msg})") from exc
    if not isinstance(obj, dict):
        raise RecordError(f"expected a JSON object, got {type(obj).__name__}")
    return obj


# ------------------------------------------------------------------ record parsers

AUTH_TYPES = {4624: "logon_success", 4625: "logon_failure", 4634: "logoff", 4672: "special_privileges"}


def parse_auth_record(raw: str, src_file: str, line_no: int) -> NormalizedEvent:
    rec = _load_json_object(raw)
    code = to_int(rec.get("EventID"), required=True, name="EventID")
    ts = parse_timestamp(rec.get("TimeCreated"))
    host = norm_host(rec.get("Computer"))
    if not host:
        raise RecordError("missing host (Computer)")
    user, dom = norm_user(rec.get("TargetUserName"), rec.get("TargetDomainName"))
    return NormalizedEvent(
        event_id=make_event_id("AUTH", rec.get("RecordID"), raw),
        source="auth", event_type=AUTH_TYPES.get(code, f"auth_{code}"),
        timestamp=ts, raw=raw, src_file=src_file, line_no=line_no,
        host=host, user=user, user_domain=dom,
        src_ip=norm_ip(rec.get("IpAddress")),
        event_code=code, logon_type=to_int(rec.get("LogonType")),
        status=None if _blank(rec.get("Status")) else str(rec["Status"]),
    )


def parse_process_record(raw: str, src_file: str, line_no: int) -> NormalizedEvent:
    rec = _load_json_object(raw)
    code = to_int(rec.get("EventID"), required=True, name="EventID")
    if code != 1:
        raise RecordError(f"unsupported Sysmon EventID {code} (only 1 = process creation)")
    ts = parse_timestamp(rec.get("UtcTime"))
    host = norm_host(rec.get("Computer"))
    if not host:
        raise RecordError("missing host (Computer)")
    guid = require_str(rec, "ProcessGuid")
    image = require_str(rec, "Image")
    user, dom = norm_user(rec.get("User"))
    return NormalizedEvent(
        event_id=make_event_id("PROC", rec.get("RecordID"), raw),
        source="process", event_type="process_create",
        timestamp=ts, raw=raw, src_file=src_file, line_no=line_no,
        host=host, user=user, user_domain=dom, event_code=code,
        process_guid=guid.upper(), process_id=to_int(rec.get("ProcessId")),
        image=image, command_line=None if _blank(rec.get("CommandLine")) else rec["CommandLine"],
        parent_guid=None if _blank(rec.get("ParentProcessGuid")) else str(rec["ParentProcessGuid"]).upper(),
        parent_image=None if _blank(rec.get("ParentImage")) else rec["ParentImage"],
        hashes=None if _blank(rec.get("Hashes")) else rec["Hashes"],
    )


def parse_network_record(rec: dict[str, Any], raw: str, src_file: str, line_no: int) -> NormalizedEvent:
    ts = parse_timestamp(rec.get("timestamp"))
    return NormalizedEvent(
        event_id=make_event_id("NET", rec.get("session_id"), raw),
        source="network", event_type="network_connection",
        timestamp=ts, raw=raw, src_file=src_file, line_no=line_no,
        host=norm_host(rec.get("src_host")),
        src_ip=norm_ip(rec.get("src_ip"), required=True, name="src_ip"),
        dst_ip=norm_ip(rec.get("dst_ip"), required=True, name="dst_ip"),
        src_port=to_int(rec.get("src_port")),
        dst_port=to_int(rec.get("dst_port"), required=True, name="dst_port"),
        protocol=None if _blank(rec.get("protocol")) else str(rec["protocol"]).lower(),
        bytes_out=to_int(rec.get("bytes_out"), required=True, name="bytes_out"),
        bytes_in=to_int(rec.get("bytes_in"), required=True, name="bytes_in"),
        action=None if _blank(rec.get("action")) else str(rec["action"]).lower(),
        app=None if _blank(rec.get("app")) else str(rec["app"]).lower(),
    )


def parse_dns_record(raw: str, src_file: str, line_no: int) -> NormalizedEvent:
    rec = _load_json_object(raw)
    ts = parse_timestamp(rec.get("timestamp"))
    query = require_str(rec, "query").lower().rstrip(".")
    host = norm_host(rec.get("client_host"))
    ip = norm_ip(rec.get("client_ip"))
    if not host and not ip:
        raise RecordError("missing client (client_host and client_ip)")
    answers_raw = rec.get("answers") or []
    if not isinstance(answers_raw, list):
        answers_raw = [answers_raw]
    answers = [a for a in (norm_ip(x) for x in answers_raw) if a]
    return NormalizedEvent(
        event_id=make_event_id("DNS", rec.get("query_id"), raw),
        source="dns", event_type="dns_query",
        timestamp=ts, raw=raw, src_file=src_file, line_no=line_no,
        host=host, src_ip=ip, query=query,
        qtype=None if _blank(rec.get("qtype")) else str(rec["qtype"]).upper(),
        rcode=None if _blank(rec.get("rcode")) else str(rec["rcode"]).upper(),
        answers=answers,
    )


# ------------------------------------------------------------------ file parsers


def _parse_lines(path: Path, source: str,
                 record_parser: Callable[[str, str, int], NormalizedEvent]) -> ParseResult:
    result = ParseResult(src_file=path.name, source=source)
    with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        for line_no, line in enumerate(fh, start=1):
            raw = line.rstrip("\r\n")
            if not raw.strip():
                result.blank_lines += 1
                continue
            try:
                result.events.append(record_parser(raw, path.name, line_no))
            except RecordError as exc:
                result.issues.append(ParseIssue(path.name, line_no, str(exc), raw))
            except Exception as exc:  # noqa: BLE001 - any surprise is a bad record, not a crash
                result.issues.append(ParseIssue(path.name, line_no, f"unexpected error: {exc!r}", raw))
    return result


def parse_jsonl(path: Path, source: str) -> ParseResult:
    parsers = {"auth": parse_auth_record, "process": parse_process_record, "dns": parse_dns_record}
    if source not in parsers:
        raise ValueError(f"No JSONL parser for source {source!r}")
    return _parse_lines(path, source, parsers[source])


def parse_network_csv(path: Path) -> ParseResult:
    """CSV with a header row. Columns are matched by name, so their order may vary."""
    result = ParseResult(src_file=path.name, source="network")
    with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        header_line = fh.readline()
        header = [h.strip().lower() for h in next(csv.reader([header_line]), [])]
        missing = {"timestamp", "src_ip", "dst_ip", "dst_port", "bytes_out", "bytes_in"} - set(header)
        if missing:
            result.issues.append(ParseIssue(path.name, 1, f"CSV header missing columns: {sorted(missing)}",
                                            header_line.rstrip("\r\n")))
            return result
        for line_no, line in enumerate(fh, start=2):
            raw = line.rstrip("\r\n")
            if not raw.strip():
                result.blank_lines += 1
                continue
            try:
                values = next(csv.reader([raw]))
                if len(values) != len(header):
                    raise RecordError(f"wrong column count ({len(values)}, expected {len(header)})")
                rec = dict(zip(header, values))
                result.events.append(parse_network_record(rec, raw, path.name, line_no))
            except RecordError as exc:
                result.issues.append(ParseIssue(path.name, line_no, str(exc), raw))
            except Exception as exc:  # noqa: BLE001
                result.issues.append(ParseIssue(path.name, line_no, f"unexpected error: {exc!r}", raw))
    return result


# Default file name -> source mapping used by the ingest pipeline.
KNOWN_FILES = {
    "auth.jsonl": "auth",
    "process.jsonl": "process",
    "network.csv": "network",
    "dns.jsonl": "dns",
}


def parse_file(path: str | Path, source: str | None = None) -> ParseResult:
    """Parse one log file. ``source`` defaults to the KNOWN_FILES mapping."""
    p = Path(path)
    source = source or KNOWN_FILES.get(p.name.lower())
    if source is None:
        raise ValueError(f"Cannot infer log source for {p.name}; pass source= explicitly")
    if not p.is_file():
        raise FileNotFoundError(p)
    if source == "network":
        return parse_network_csv(p)
    return parse_jsonl(p, source)
