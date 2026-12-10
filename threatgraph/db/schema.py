"""Graph schema: uniqueness constraints (which also index the MERGE keys)."""

from __future__ import annotations

from threatgraph.db.store import GraphStore
from threatgraph.ingest.extractor import ENTITY_KEYS

CONSTRAINTS = [("Event", "id"), ("Detection", "id")] + list(ENTITY_KEYS.items())
INDEXES = [("Event", "type"), ("Event", "source"), ("Event", "ts")]


def ensure_schema(store: GraphStore) -> None:
    """Create constraints and indexes if absent. Safe to call repeatedly."""
    for label, prop in CONSTRAINTS:
        store.query(
            f"CREATE CONSTRAINT {label.lower()}_{prop}_unique IF NOT EXISTS "
            f"FOR (n:{label}) REQUIRE n.{prop} IS UNIQUE"
        )
    for label, prop in INDEXES:
        store.query(f"CREATE INDEX {label.lower()}_{prop}_idx IF NOT EXISTS FOR (n:{label}) ON (n.{prop})")
