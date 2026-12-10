import json
import sys
from pathlib import Path

import pytest

# Make the `threatgraph` package importable without installing it.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from threatgraph.data.generator import generate  # noqa: E402
from threatgraph.db import GraphStore  # noqa: E402
from threatgraph.ingest.loader import ingest_directory  # noqa: E402


@pytest.fixture(scope="session")
def dataset_dir(tmp_path_factory) -> Path:
    """A freshly generated dataset (default seed), independent of data/sample_logs."""
    out = tmp_path_factory.mktemp("sample_logs")
    generate(out)
    return out


@pytest.fixture(scope="session")
def ground_truth(dataset_dir) -> dict:
    return json.loads((dataset_dir / "attack_ground_truth.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def loaded(tmp_path_factory, dataset_dir):
    """A GraphStore with the dataset ingested once, plus the ingest report."""
    store = GraphStore(tmp_path_factory.mktemp("graph") / "graph_db")
    report = ingest_directory(store, dataset_dir)
    yield store, report
    store.close()
