"""Tiny handcrafted log scenarios, ingested through the real parse -> load pipeline."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from threatgraph.db import GraphStore
from threatgraph.ingest.loader import ingest_directory

T0 = datetime(2026, 11, 24, 9, 0, tzinfo=timezone.utc)
NET_COLS = ["session_id", "timestamp", "src_host", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
            "bytes_out", "bytes_in", "action", "app"]


class Scenario:
    def __init__(self):
        self.auth, self.proc, self.net, self.dns = [], [], [], []

    def t(self, seconds: float) -> datetime:
        return T0 + timedelta(seconds=seconds)

    def logon(self, sec, host, user, ip=None, ok=True, logon_type=3):
        self.auth.append({"RecordID": len(self.auth) + 1, "EventID": 4624 if ok else 4625,
                          "TimeCreated": self.t(sec).isoformat(), "Computer": host, "TargetUserName": user,
                          "IpAddress": ip or "-", "LogonType": logon_type})
        return self

    def privileges(self, sec, host, user, ip=None):
        self.auth.append({"RecordID": len(self.auth) + 1, "EventID": 4672, "TimeCreated": self.t(sec).isoformat(),
                          "Computer": host, "TargetUserName": user, "IpAddress": ip or "-"})
        return self

    def process(self, sec, host, user, guid, image, cmd="", parent_guid=None, parent_image=None):
        self.proc.append({"RecordID": len(self.proc) + 1, "EventID": 1,
                          "UtcTime": self.t(sec).strftime("%Y-%m-%d %H:%M:%S.000"), "Computer": host,
                          "User": f"CORP\\{user}", "ProcessGuid": guid, "Image": image,
                          "CommandLine": f'"{image}" {cmd}'.strip(), "ParentProcessGuid": parent_guid,
                          "ParentImage": parent_image})
        return self

    def conn(self, sec, host, src_ip, dst_ip, bytes_out=500, bytes_in=500, port=443):
        self.net.append({"session_id": len(self.net) + 1, "timestamp": self.t(sec).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "src_host": host, "src_ip": src_ip, "src_port": 50000, "dst_ip": dst_ip, "dst_port": port,
                         "protocol": "tcp", "bytes_out": int(bytes_out), "bytes_in": int(bytes_in),
                         "action": "allow", "app": "ssl"})
        return self

    def lookup(self, sec, host, ip, query, answers):
        self.dns.append({"query_id": len(self.dns) + 1, "timestamp": self.t(sec).isoformat(), "client_host": host,
                         "client_ip": ip, "query": query, "answers": answers})
        return self

    def write(self, out: Path) -> Path:
        out.mkdir(parents=True, exist_ok=True)
        for name, recs in (("auth.jsonl", self.auth), ("process.jsonl", self.proc), ("dns.jsonl", self.dns)):
            if recs:
                (out / name).write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
        if self.net:
            buf = io.StringIO()
            w = csv.writer(buf, lineterminator="\n")
            w.writerow(NET_COLS)
            for r in self.net:
                w.writerow([r[c] for c in NET_COLS])
            (out / "network.csv").write_text(buf.getvalue(), encoding="utf-8")
        return out

    def load(self, tmp_path: Path) -> GraphStore:
        store = GraphStore(tmp_path / "graph_db")
        ingest_directory(store, self.write(tmp_path / "logs"))
        return store
