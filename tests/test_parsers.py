"""Parsers: normalization, required/optional fields, malformed input."""

import json
import os
from datetime import timezone

import pytest

from threatgraph.ingest.parsers import (
    RecordError, make_event_id, norm_host, norm_ip, norm_user, parse_auth_record,
    parse_dns_record, parse_file, parse_process_record, parse_timestamp,
)

AUTH_OK = {"RecordID": 5, "EventID": 4624, "TimeCreated": "2026-11-24T10:24:00.000Z",
           "Computer": "DC-01.corp.local", "TargetUserName": "adm-jchen", "TargetDomainName": "CORP",
           "IpAddress": "10.10.1.114", "LogonType": 3}
PROC_OK = {"RecordID": 9, "EventID": 1, "UtcTime": "2026-11-24 09:12:41.000", "Computer": "WS-014.corp.local",
           "User": "CORP\\mlopez", "ProcessGuid": "{abc}", "ProcessId": 42, "Image": "C:\\x\\WINWORD.EXE",
           "CommandLine": "\"C:\\x\\WINWORD.EXE\" /n", "ParentProcessGuid": "{def}", "ParentImage": "C:\\x\\OUTLOOK.EXE"}


# ---------------------------------------------------------------- helpers

@pytest.mark.parametrize("value,expected", [
    ("2026-11-24T10:00:00Z", "2026-11-24T10:00:00+00:00"),
    ("2026-11-24T10:00:00.123Z", "2026-11-24T10:00:00.123000+00:00"),
    ("2026-11-24 10:00:00.123", "2026-11-24T10:00:00.123000+00:00"),       # Sysmon, naive = UTC
    ("2026-11-24T12:00:00+02:00", "2026-11-24T10:00:00+00:00"),            # converted to UTC
])
def test_timestamps(value, expected):
    ts = parse_timestamp(value)
    assert ts.tzinfo == timezone.utc and ts.isoformat() == expected


@pytest.mark.parametrize("bad", [None, "", "-", "2026-11-31 25:61:00", "yesterday", 12345])
def test_bad_timestamps(bad):
    with pytest.raises(RecordError):
        parse_timestamp(bad)


def test_normalizers():
    assert norm_host("ws-014.corp.local") == "WS-014"
    assert norm_host("-") is None and norm_host("") is None
    assert norm_user("CORP\\MLopez") == ("mlopez", "CORP")
    assert norm_user("NT AUTHORITY\\SYSTEM") == ("system", "NT AUTHORITY")
    assert norm_user("jdoe@corp.local") == ("jdoe", "CORP")
    assert norm_user("-") == (None, None)
    assert norm_ip("-") is None and norm_ip("not-an-ip") is None
    assert norm_ip(" 10.0.0.1 ") == "10.0.0.1"
    with pytest.raises(RecordError):
        norm_ip("999.1.1.1", required=True)


def test_event_id_stable_and_hash_fallback():
    assert make_event_id("AUTH", 7, "x") == "AUTH-000007"
    a = make_event_id("AUTH", None, "same raw line")
    assert a == make_event_id("AUTH", None, "same raw line") and a.startswith("AUTH-H")
    assert a != make_event_id("AUTH", None, "other raw line")


# ---------------------------------------------------------------- records

def test_auth_record():
    raw = json.dumps(AUTH_OK)
    ev = parse_auth_record(raw, "auth.jsonl", 3)
    assert (ev.event_id, ev.event_type, ev.host, ev.user, ev.src_ip, ev.logon_type) == \
        ("AUTH-000005", "logon_success", "DC-01", "adm-jchen", "10.10.1.114", 3)
    assert ev.raw == raw and ev.line_no == 3


def test_auth_placeholder_ip_becomes_none():
    ev = parse_auth_record(json.dumps({**AUTH_OK, "IpAddress": "-", "LogonType": 2}), "a", 1)
    assert ev.src_ip is None
    assert "src_ip" not in ev.to_props()


def test_unknown_auth_code_is_kept_not_rejected():
    ev = parse_auth_record(json.dumps({**AUTH_OK, "EventID": 4740}), "a", 1)
    assert ev.event_type == "auth_4740"


@pytest.mark.parametrize("drop,reason", [("TimeCreated", "timestamp"), ("Computer", "host"), ("EventID", "EventID")])
def test_auth_missing_required(drop, reason):
    rec = {k: v for k, v in AUTH_OK.items() if k != drop}
    with pytest.raises(RecordError, match=reason):
        parse_auth_record(json.dumps(rec), "a", 1)


def test_process_record_and_missing_optional_user():
    ev = parse_process_record(json.dumps(PROC_OK), "p", 1)
    assert ev.process_guid == "{ABC}" and ev.parent_guid == "{DEF}" and ev.user == "mlopez"
    rec = {k: v for k, v in PROC_OK.items() if k not in ("User", "ParentProcessGuid", "ParentImage")}
    ev2 = parse_process_record(json.dumps(rec), "p", 1)
    assert ev2.user is None and ev2.parent_guid is None


@pytest.mark.parametrize("drop", ["ProcessGuid", "Image", "UtcTime", "Computer"])
def test_process_missing_required(drop):
    with pytest.raises(RecordError):
        parse_process_record(json.dumps({k: v for k, v in PROC_OK.items() if k != drop}), "p", 1)


def test_process_wrong_sysmon_event_rejected():
    with pytest.raises(RecordError, match="unsupported"):
        parse_process_record(json.dumps({**PROC_OK, "EventID": 3}), "p", 1)


def test_dns_record_answers_filtered():
    rec = {"query_id": 1, "timestamp": "2026-11-24T10:00:00Z", "client_host": "WS-1", "client_ip": "10.1.1.1",
           "query": "Example.NET.", "answers": ["192.0.2.1", "garbage", None]}
    ev = parse_dns_record(json.dumps(rec), "d", 1)
    assert ev.query == "example.net" and ev.answers == ["192.0.2.1"]


@pytest.mark.parametrize("raw", ["{not json", "[1,2,3]", '"just a string"', "null", "\x00\x01"])
def test_non_object_json_rejected(raw):
    with pytest.raises(RecordError):
        parse_dns_record(raw, "d", 1)


# ---------------------------------------------------------------- files

def test_generated_files_reject_exactly_the_injected_records(dataset_dir):
    manifest = json.loads((dataset_dir / "manifest.json").read_text())
    expected = {}
    for m in manifest["malformed_injected"]:
        expected[m["source"]] = expected.get(m["source"], 0) + 1
    for name, source in [("auth.jsonl", "auth"), ("process.jsonl", "process"),
                         ("network.csv", "network"), ("dns.jsonl", "dns")]:
        r = parse_file(dataset_dir / name)
        assert len(r.issues) == expected[source], [(i.line_no, i.reason) for i in r.issues]
        assert all(i.raw is not None for i in r.issues)


def test_raw_line_preserved_exactly(dataset_dir):
    for name in ("auth.jsonl", "network.csv"):
        lines = (dataset_dir / name).read_text(encoding="utf-8").split("\n")
        for ev in parse_file(dataset_dir / name).events[:200]:
            assert ev.raw == lines[ev.line_no - 1]


def test_csv_columns_matched_by_name(tmp_path):
    p = tmp_path / "network.csv"
    p.write_text("dst_ip,src_ip,timestamp,dst_port,bytes_out,bytes_in\n"
                 "192.0.2.1,10.0.0.5,2026-11-24T10:00:00Z,443,10,20\n", encoding="utf-8")
    ev = parse_file(p).events[0]
    assert (ev.src_ip, ev.dst_ip, ev.dst_port) == ("10.0.0.5", "192.0.2.1", 443)
    assert ev.event_id.startswith("NET-H")   # no session_id -> content hash


def test_csv_missing_required_header(tmp_path):
    p = tmp_path / "network.csv"
    p.write_text("timestamp,src_ip\n2026-11-24T10:00:00Z,10.0.0.5\n", encoding="utf-8")
    r = parse_file(p)
    assert not r.events and "header missing" in r.issues[0].reason


def test_random_binary_file_never_crashes(tmp_path):
    p = tmp_path / "process.jsonl"
    p.write_bytes(os.urandom(20_000))
    r = parse_file(p)
    assert not r.events and r.issues


def test_unknown_file_needs_explicit_source(tmp_path):
    p = tmp_path / "weird.log"
    p.write_text("x\n")
    with pytest.raises(ValueError):
        parse_file(p)
    assert parse_file(p, source="dns").issues
