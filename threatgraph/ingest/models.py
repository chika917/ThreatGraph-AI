"""Normalized event model shared by parsers, extractor and loader."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

LOGON_TYPES = {
    2: "interactive", 3: "network", 4: "batch", 5: "service", 7: "unlock",
    8: "network-cleartext", 9: "new-credentials", 10: "remote-interactive (RDP)", 11: "cached-interactive",
}


@dataclass
class NormalizedEvent:
    """One security event, source-agnostic, with its original raw record preserved."""

    event_id: str
    source: str                 # auth | process | network | dns
    event_type: str             # logon_success, process_create, network_connection, dns_query, ...
    timestamp: datetime         # timezone-aware UTC
    raw: str                    # the exact original line, byte-for-byte as read
    src_file: str
    line_no: int

    host: str | None = None
    user: str | None = None
    user_domain: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    bytes_out: int | None = None
    bytes_in: int | None = None
    action: str | None = None
    app: str | None = None

    event_code: int | None = None
    logon_type: int | None = None
    status: str | None = None

    process_guid: str | None = None
    process_id: int | None = None
    image: str | None = None
    command_line: str | None = None
    parent_guid: str | None = None
    parent_image: str | None = None
    hashes: str | None = None

    query: str | None = None
    qtype: str | None = None
    rcode: str | None = None
    answers: list[str] = field(default_factory=list)

    @property
    def summary(self) -> str:
        """Short human-readable description, derived only from fields in the record."""
        t = self.event_type
        if self.source == "auth":
            lt = LOGON_TYPES.get(self.logon_type or -1, f"type {self.logon_type}" if self.logon_type else "")
            frm = f" from {self.src_ip}" if self.src_ip else ""
            label = {
                "logon_success": "Logon success", "logon_failure": "Logon FAILED",
                "logoff": "Logoff", "special_privileges": "Admin privileges assigned",
            }.get(t, f"Auth event {self.event_code}")
            extra = f" ({lt})" if lt else ""
            return f"{label}: {self.user or '?'} on {self.host}{frm}{extra}"
        if self.source == "process":
            name = (self.image or "?").rsplit("\\", 1)[-1]
            parent = (self.parent_image or "?").rsplit("\\", 1)[-1]
            return f"{parent} -> {name} on {self.host} as {self.user or '?'}"
        if self.source == "network":
            return (f"{self.host or self.src_ip} -> {self.dst_ip}:{self.dst_port} "
                    f"({self.bytes_out:,} B out / {self.bytes_in:,} B in, {self.action})")
        if self.source == "dns":
            ans = ", ".join(self.answers) if self.answers else self.rcode
            return f"{self.host or self.src_ip} resolved {self.query} -> {ans}"
        return t

    def to_props(self) -> dict[str, Any]:
        """Flat Event-node properties with every None removed.

        None must never reach ``SET e += $props``: in Cypher that would DELETE
        an existing property instead of leaving it alone.
        """
        props: dict[str, Any] = {
            "source": self.source, "type": self.event_type, "raw": self.raw,
            "src_file": self.src_file, "line_no": self.line_no, "summary": self.summary,
            "event_code": self.event_code, "logon_type": self.logon_type, "status": self.status,
            "src_port": self.src_port, "dst_port": self.dst_port, "protocol": self.protocol,
            "bytes_out": self.bytes_out, "bytes_in": self.bytes_in, "action": self.action, "app": self.app,
            "command_line": self.command_line, "image": self.image,
            "query": self.query, "qtype": self.qtype, "rcode": self.rcode,
            "answers": list(self.answers) if self.answers else None,
        }
        return {k: v for k, v in props.items() if v is not None}


@dataclass(frozen=True)
class ParseIssue:
    """A record that could not be ingested, kept with its raw text for review."""

    src_file: str
    line_no: int
    reason: str
    raw: str


@dataclass
class ParseResult:
    src_file: str
    source: str
    events: list[NormalizedEvent] = field(default_factory=list)
    issues: list[ParseIssue] = field(default_factory=list)
    blank_lines: int = 0

    @property
    def total_lines(self) -> int:
        return len(self.events) + len(self.issues) + self.blank_lines
