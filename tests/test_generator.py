"""Synthetic dataset: determinism, volume, attack consistency."""

import base64
import json
import re

from threatgraph.data.generator import C2_DOMAIN, generate
from threatgraph.ingest.parsers import KNOWN_FILES, parse_file


def _read_all(d):
    return {f: (d / f).read_bytes() for f in [*KNOWN_FILES, "attack_ground_truth.json"]}


def test_same_seed_is_byte_identical(tmp_path):
    generate(tmp_path / "a", seed=7)
    generate(tmp_path / "b", seed=7)
    assert _read_all(tmp_path / "a") == _read_all(tmp_path / "b")


def test_different_seed_differs(tmp_path):
    generate(tmp_path / "a", seed=7)
    generate(tmp_path / "b", seed=8)
    assert _read_all(tmp_path / "a") != _read_all(tmp_path / "b")


def test_volume_and_sources(dataset_dir):
    m = json.loads((dataset_dir / "manifest.json").read_text())
    assert 1900 <= m["valid_events"] <= 2200
    assert set(m["valid_by_source"]) == {"auth", "process", "network", "dns"}
    assert all(n >= 250 for n in m["valid_by_source"].values())
    assert len(m["malformed_injected"]) == 10


def test_ground_truth_ids_exist_in_logs(dataset_dir, ground_truth):
    parsed = {e.event_id for f in KNOWN_FILES for e in parse_file(dataset_dir / f).events}
    for stage, info in ground_truth["stages"].items():
        missing = set(info["event_ids"]) - parsed
        assert not missing, f"{stage}: {sorted(missing)[:5]}"


def test_attack_stages_are_chronological(ground_truth):
    order = ["initial_access", "execution", "c2_beaconing", "discovery", "credential_access",
             "lateral_movement", "collection", "exfiltration"]
    firsts = [ground_truth["stages"][s]["first_seen"] for s in order]
    assert firsts == sorted(firsts)
    assert ground_truth["stages"]["precondition_cached_credentials"]["first_seen"] < firsts[0]


def test_encoded_powershell_is_real_and_points_at_c2(dataset_dir):
    lines = (dataset_dir / "process.jsonl").read_text(encoding="utf-8").splitlines()
    cmd = next(json.loads(l)["CommandLine"] for l in lines if "-Enc " in l)
    payload = re.search(r"-Enc (\S+)", cmd).group(1)
    decoded = base64.b64decode(payload).decode("utf-16-le")
    assert C2_DOMAIN in decoded and "DownloadString" in decoded


def test_only_reserved_external_infrastructure(dataset_dir):
    """External IPs must be RFC 5737 documentation ranges."""
    for e in parse_file(dataset_dir / "network.csv").events:
        if not e.dst_ip.startswith("10."):
            assert e.dst_ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")), e.dst_ip
