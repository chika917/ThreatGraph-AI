"""Load parsed events into Relate and derive entity relationships.

Entry points:
    ingest_events(store, events)      -> LoadStats
    ingest_directory(store, log_dir)  -> IngestReport   (parse + load + derive)

Loading is idempotent: everything is MERGE on unique keys and derived
relationships SET (not increment) their aggregates, so ingesting the same
files twice leaves the graph unchanged.

The whole load runs in one transaction: a failure part-way leaves the graph
exactly as it was before.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from threatgraph.db import queries as Q
from threatgraph.db.schema import ensure_schema
from threatgraph.db.store import GraphStore
from threatgraph.ingest.extractor import GraphBatch, extract
from threatgraph.ingest.models import NormalizedEvent, ParseIssue, ParseResult
from threatgraph.ingest.parsers import KNOWN_FILES, parse_file

log = logging.getLogger(__name__)
BATCH_SIZE = 500


def _chunks(rows: list[Any], size: int = BATCH_SIZE) -> Iterable[list[Any]]:
    for i in range(0, len(rows), size):
        yield rows[i:i + size]


@dataclass
class LoadStats:
    events_submitted: int
    nodes_before: int
    nodes_after: int
    rels_before: int
    rels_after: int
    batch_counts: dict[str, int]
    derived: dict[str, int]
    elapsed_ms: float

    @property
    def nodes_created(self) -> int:
        return self.nodes_after - self.nodes_before

    @property
    def rels_created(self) -> int:
        return self.rels_after - self.rels_before


@dataclass
class IngestReport:
    files: list[dict[str, Any]] = field(default_factory=list)
    issues: list[ParseIssue] = field(default_factory=list)
    missing_files: list[str] = field(default_factory=list)
    load: LoadStats | None = None

    @property
    def events_parsed(self) -> int:
        return sum(f["events"] for f in self.files)


def _load_batch(store: GraphStore, batch: GraphBatch) -> dict[str, int]:
    """Write a GraphBatch and derive relationships, atomically."""

    def work(run) -> dict[str, int]:
        for label, ents in batch.entities.items():
            rows = [{"key": k, "props": p} for k, p in ents.items()]
            for chunk in _chunks(rows):
                run(Q.merge_entities(label), {"rows": chunk})
        for label, ents in batch.stubs.items():
            rows = [{"key": k, "props": p} for k, p in ents.items()]
            for chunk in _chunks(rows):
                run(Q.merge_stubs(label), {"rows": chunk})
        for chunk in _chunks(batch.events):
            run(Q.MERGE_EVENTS, {"rows": chunk})
        for (rel, label), rows in batch.links.items():
            for chunk in _chunks(rows):
                run(Q.merge_links(rel, label), {"rows": chunk})
        derived = {}
        for name, cypher in Q.DERIVE.items():
            run(cypher)
            derived[name] = run(f"MATCH ()-[r:{name}]->() RETURN count(r) AS n").scalar(0)
        return derived

    return store.transaction(work)


def ingest_events(store: GraphStore, events: list[NormalizedEvent]) -> LoadStats:
    start = time.perf_counter()
    ensure_schema(store)
    nodes_before = store.query(Q.COUNT_NODES).scalar(0)
    rels_before = store.query(Q.COUNT_RELS).scalar(0)

    batch = extract(events)
    derived = _load_batch(store, batch)

    stats = LoadStats(
        events_submitted=len(events),
        nodes_before=nodes_before, nodes_after=store.query(Q.COUNT_NODES).scalar(0),
        rels_before=rels_before, rels_after=store.query(Q.COUNT_RELS).scalar(0),
        batch_counts=batch.counts(), derived=derived,
        elapsed_ms=(time.perf_counter() - start) * 1000,
    )
    log.info("Loaded %d events: +%d nodes, +%d relationships in %.0f ms",
             len(events), stats.nodes_created, stats.rels_created, stats.elapsed_ms)
    return stats


def ingest_directory(store: GraphStore, log_dir: str | Path) -> IngestReport:
    """Parse every known log file in ``log_dir`` and load the results."""
    report = IngestReport()
    events: list[NormalizedEvent] = []
    for name in KNOWN_FILES:
        path = Path(log_dir) / name
        if not path.is_file():
            report.missing_files.append(name)
            continue
        result: ParseResult = parse_file(path)
        events.extend(result.events)
        report.issues.extend(result.issues)
        report.files.append({"file": name, "source": result.source, "events": len(result.events),
                             "rejected": len(result.issues), "blank": result.blank_lines})
    if not events:
        raise ValueError(f"No parsable events found in {log_dir} (missing: {report.missing_files})")
    report.load = ingest_events(store, events)
    return report
