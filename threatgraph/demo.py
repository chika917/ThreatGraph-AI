"""One-click demo lifecycle: generate -> ingest -> detect, and reset."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from threatgraph.data.generator import DEFAULT_SEED, generate
from threatgraph.db import queries as Q
from threatgraph.db.store import GraphStore
from threatgraph.detection.engine import RunResult, last_run, run_detections
from threatgraph.ingest.loader import IngestReport, ingest_directory
from threatgraph.ingest.parsers import KNOWN_FILES

GENERATED_FILES = [*KNOWN_FILES, "manifest.json", "attack_ground_truth.json"]


@dataclass
class DemoResult:
    manifest: dict[str, Any]
    ingest: IngestReport
    detections: RunResult
    elapsed_s: float


def load_demo(store: GraphStore, sample_dir: str | Path, seed: int = DEFAULT_SEED,
              progress: Callable[[str], None] | None = None) -> DemoResult:
    """Generate the seeded dataset, ingest it and run every rule. Safe to repeat."""
    say = progress or (lambda _msg: None)
    start = time.perf_counter()
    say("Generating seeded synthetic logs (auth, Sysmon, firewall, DNS)...")
    manifest = generate(sample_dir, seed=seed)
    say(f"Ingesting {manifest['valid_events']:,} events into Relate (parameterized MERGE)...")
    report = ingest_directory(store, sample_dir)
    say("Running 6 Cypher detection rules...")
    result = run_detections(store)
    say(f"Done: {len(result.detections)} confirmed findings.")
    return DemoResult(manifest, report, result, time.perf_counter() - start)


def reset_demo(store: GraphStore, sample_dir: str | Path | None = None) -> dict[str, int]:
    """Delete every node and relationship (schema is kept) and the generated log files.

    Only the files this app generates are removed - never anything else in the folder.
    """
    before = {"nodes": store.query(Q.COUNT_NODES).scalar(0), "relationships": store.query(Q.COUNT_RELS).scalar(0)}
    store.transaction(lambda run: run("MATCH (n) DETACH DELETE n"))
    removed = 0
    if sample_dir is not None:
        for name in GENERATED_FILES:
            p = Path(sample_dir) / name
            if p.is_file():
                p.unlink()
                removed += 1
    return {**before, "files_removed": removed}


def graph_status(store: GraphStore) -> dict[str, Any]:
    q = lambda c: store.query(c).scalar(0)
    return {
        "nodes": q(Q.COUNT_NODES),
        "relationships": q(Q.COUNT_RELS),
        "events": q("MATCH (e:Event) RETURN count(e) AS n"),
        "detections": q("MATCH (d:Detection) RETURN count(d) AS n"),
        "last_run": last_run(store),
    }
