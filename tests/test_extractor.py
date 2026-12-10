"""Extractor: dedupe, None-stripping, stub semantics, links."""

import json

import pytest

from threatgraph.ingest.extractor import GraphBatch, extract
from threatgraph.ingest.parsers import parse_process_record


def _proc(record_id, guid, parent, image="C:\\a\\child.exe", parent_image="C:\\a\\parent.exe", user="CORP\\u1"):
    rec = {"RecordID": record_id, "EventID": 1, "UtcTime": "2026-11-24 10:00:00.000", "Computer": "WS-1",
           "User": user, "ProcessGuid": guid, "Image": image, "CommandLine": f'"{image}" /x',
           "ParentProcessGuid": parent, "ParentImage": parent_image}
    return parse_process_record(json.dumps(rec), "p", record_id)


def test_duplicate_events_kept_once():
    e = _proc(1, "{C}", "{P}")
    b = extract([e, e, e])
    assert len(b.events) == 1
    assert len(b.links[("CREATED", "Process")]) == 1


def test_no_none_values_reach_props():
    b = extract([_proc(1, "{C}", None, user=None)])
    for ents in b.entities.values():
        for props in ents.values():
            assert None not in props.values()
    assert None not in b.events[0]["props"].values()
    assert ("BY_USER", "User") not in b.links
    assert ("PARENT", "Process") not in b.links


def test_parent_is_stub_until_observed():
    child = _proc(2, "{C}", "{P}")
    b = extract([child])
    assert "{P}" in b.stubs["Process"] and "{P}" not in b.entities["Process"]
    # Now the parent's own creation event is seen too: it is promoted to a full entity.
    parent = _proc(1, "{P}", "{GP}", image="C:\\a\\parent.exe")
    b2 = extract([child, parent])
    assert "{P}" in b2.entities["Process"] and "{P}" not in b2.stubs["Process"]
    assert b2.entities["Process"]["{P}"]["command_line"].endswith("/x")


@pytest.mark.parametrize("addr,internal", [
    ("10.10.1.114", True), ("172.20.0.1", True), ("192.168.1.1", True), ("127.0.0.1", True),
    ("203.0.113.66", False), ("198.51.100.23", False), ("192.0.2.10", False),   # documentation = external
    ("8.8.8.8", False), ("172.32.0.1", False),
])
def test_internal_ip_classification(addr, internal):
    from threatgraph.ingest.extractor import is_internal_ip
    assert is_internal_ip(addr) is internal


def test_unknown_link_type_rejected():
    with pytest.raises(ValueError):
        GraphBatch().link("OWNS", "Host", "e1", "k")


def test_full_dataset_extraction(dataset_dir):
    from threatgraph.ingest.parsers import KNOWN_FILES, parse_file
    events = [e for f in KNOWN_FILES for e in parse_file(dataset_dir / f).events]
    b = extract(events)
    assert len(b.events) == len({e.event_id for e in events})  # duplicate DNS line collapsed
    assert len(b.events) == len(events) - 1
    assert {"User", "Host", "IP", "Process", "Domain"} <= set(b.entities)
