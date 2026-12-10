"""GraphStore tests: persistence, thread safety, transactions, guards, errors."""

from __future__ import annotations

import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from threatgraph.db import (
    ConstraintError,
    GraphStore,
    GraphStoreError,
    QuerySyntaxError,
    QueryTimeoutError,
    StoreLockedError,
    WriteNotAllowedError,
    get_store,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def store(tmp_path):
    s = GraphStore(tmp_path / "graph_db")
    yield s
    s.close()


def test_write_read_and_persist(tmp_path):
    path = tmp_path / "graph_db"
    s = GraphStore(path)
    s.query("CREATE (:Host {name: $n})", {"n": "ws-01"})
    s.close()

    s2 = GraphStore(path)
    try:
        assert s2.query("MATCH (h:Host) RETURN h.name AS name").rows == [{"name": "ws-01"}]
    finally:
        s2.close()


def test_query_result_carries_provenance(store):
    res = store.query("CREATE (h:Host {name: $n}) RETURN h", {"n": "ws-02"})
    assert res.cypher.startswith("CREATE (h:Host")
    assert res.params == {"n": "ws-02"}
    assert res.columns == ["h"]
    assert res.counters.get("nodes_created") == 1
    assert res.elapsed_ms >= 0


def test_graph_values_become_plain_dicts(store):
    store.query("CREATE (:Host {name:'a'})-[:CONNECTED_TO {bytes: 10}]->(:IP {addr:'10.0.0.5'})")
    row = store.query("MATCH p=(h:Host)-[r]->(i:IP) RETURN h, r, p").rows[0]
    assert row["h"]["_kind"] == "node" and row["h"]["labels"] == ["Host"]
    assert row["h"]["properties"] == {"name": "a"}
    assert row["r"]["_kind"] == "relationship" and row["r"]["type"] == "CONNECTED_TO"
    assert row["r"]["start"] == row["h"]["id"]
    assert row["p"]["_kind"] == "path" and len(row["p"]["nodes"]) == 2


def test_concurrent_access_from_many_threads(store):
    """The core Streamlit concern: calls arrive on arbitrary threads."""
    store.query("CREATE CONSTRAINT ev_id IF NOT EXISTS FOR (e:Event) REQUIRE e.id IS UNIQUE")

    def worker(i: int) -> int:
        store.query("CREATE (:Event {id: $id, thread: $t})", {"id": f"e{i}", "t": threading.current_thread().name})
        return store.query("MATCH (e:Event) RETURN count(e) AS n").scalar()

    with ThreadPoolExecutor(max_workers=16) as pool:
        counts = list(pool.map(worker, range(200)))

    assert all(isinstance(c, int) and c >= 1 for c in counts)
    assert store.query("MATCH (e:Event) RETURN count(e) AS n").scalar() == 200
    distinct_threads = store.query("MATCH (e:Event) RETURN count(DISTINCT e.thread) AS n").scalar()
    assert distinct_threads > 1, "writes should have come from multiple caller threads"


def test_bulk_unwind_write(store):
    rows = [{"id": f"e{i}"} for i in range(2000)]
    store.query("UNWIND $rows AS r MERGE (:Event {id: r.id})", {"rows": rows})
    assert store.query("MATCH (e:Event) RETURN count(e) AS n").scalar() == 2000


def test_transaction_commits(store):
    def work(run):
        run("CREATE (:Host {name: 'a'})")
        run("CREATE (:Host {name: 'b'})")
        return "done"

    assert store.transaction(work) == "done"
    assert store.query("MATCH (h:Host) RETURN count(h) AS n").scalar() == 2


def test_transaction_rolls_back_on_error(store):
    store.query("CREATE (:Host {name: 'keep'})")

    def work(run):
        run("CREATE (:Host {name: 'temp'})")
        raise RuntimeError("simulated ingest failure")

    with pytest.raises(GraphStoreError):
        store.transaction(work)
    names = [r["n"] for r in store.query("MATCH (h:Host) RETURN h.name AS n").rows]
    assert names == ["keep"]
    # Autocommit must be restored afterwards.
    store.query("CREATE (:Host {name: 'after'})")
    assert store.query("MATCH (h:Host) RETURN count(h) AS n").scalar() == 2


def test_read_guard_blocks_writes(store):
    store.query("CREATE (:Host {name: 'a'})")
    assert store.read("MATCH (h:Host) RETURN h.name AS n").rows == [{"n": "a"}]
    for stmt in ("CREATE (:X)", "MATCH (h:Host) DETACH DELETE h", "MATCH (h) SET h.x = 1",
                 "CREATE INDEX i FOR (n:Host) ON (n.name)"):
        with pytest.raises(WriteNotAllowedError):
            store.read(stmt)
    assert store.query("MATCH (n) RETURN count(n) AS n").scalar() == 1


def test_syntax_error_translated(store):
    with pytest.raises(QuerySyntaxError) as info:
        store.query("MATCH (n RETURN n")
    assert info.value.cypher == "MATCH (n RETURN n"


def test_constraint_error_translated(store):
    store.query("CREATE CONSTRAINT host_name IF NOT EXISTS FOR (h:Host) REQUIRE h.name IS UNIQUE")
    store.query("CREATE (:Host {name: 'dup'})")
    with pytest.raises(ConstraintError):
        store.query("CREATE (:Host {name: 'dup'})")


def test_timeout_translated(tmp_path):
    s = GraphStore(tmp_path / "graph_db", statement_timeout_s=0.001)
    try:
        with pytest.raises(QueryTimeoutError):
            s.query("UNWIND range(1, 3000000) AS x RETURN sum(x) AS s")
        assert s.query("RETURN 1 AS x").scalar() == 1  # still usable afterwards
    finally:
        s.close()


def test_missing_parameter_is_an_error(store):
    with pytest.raises(GraphStoreError):
        store.query("MATCH (h:Host {name: $name}) RETURN h")


def test_registry_returns_one_store_per_path(tmp_path):
    path = tmp_path / "graph_db"
    a = get_store(path)
    b = get_store(str(path))
    try:
        assert a is b
    finally:
        a.close()
    c = get_store(path)  # reopens after close
    try:
        assert c is not a and not c.closed
    finally:
        c.close()


def test_closed_store_rejects_calls(tmp_path):
    s = GraphStore(tmp_path / "graph_db")
    s.close()
    with pytest.raises(GraphStoreError):
        s.query("RETURN 1")


def test_lock_held_by_other_process(tmp_path):
    path = tmp_path / "graph_db"
    holder = subprocess.Popen(
        [sys.executable, "-c",
         "import relate, sys, time; c = relate.connect(sys.argv[1]); print('ready', flush=True); time.sleep(30)",
         str(path)],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        assert holder.stdout.readline().strip() == "ready"
        with pytest.raises(StoreLockedError):
            GraphStore(path)
    finally:
        holder.kill()
        holder.wait()


def test_failed_open_does_not_leak_worker_thread(tmp_path):
    path = tmp_path / "graph_db"
    holder = subprocess.Popen(
        [sys.executable, "-c",
         "import relate, sys, time; c = relate.connect(sys.argv[1]); print('ready', flush=True); time.sleep(30)",
         str(path)],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        assert holder.stdout.readline().strip() == "ready"
        before = {t.name for t in threading.enumerate()}
        with pytest.raises(StoreLockedError):
            GraphStore(path)
        leaked = {t.name for t in threading.enumerate()} - before
        assert not any(n.startswith("relate-worker") for n in leaked)
    finally:
        holder.kill()
        holder.wait()


def test_reentrant_call_inside_transaction_is_rejected(store):
    def work(run):
        store.query("RETURN 1")  # wrong: must use run()

    with pytest.raises(GraphStoreError, match="inside a transaction"):
        store.transaction(work)


def _run_child(code: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-c", code, *args],
        capture_output=True, text=True, timeout=60, cwd=str(PROJECT_ROOT),
    )


def test_process_exit_closes_store_cleanly(tmp_path):
    """atexit must close the connection without errors and release the lock."""
    path = str(tmp_path / "graph_db")
    child = _run_child(
        "import sys; from threatgraph.db import get_store; "
        "get_store(sys.argv[1]).query(\"CREATE (:Host {name:'x'})\")",
        path,
    )
    assert child.returncode == 0, child.stderr
    assert "Exception ignored" not in child.stderr and "Traceback" not in child.stderr, child.stderr

    s = GraphStore(path)  # lock released, data persisted
    try:
        assert s.query("MATCH (h:Host) RETURN count(h) AS n").scalar() == 1
    finally:
        s.close()


def test_committed_writes_survive_hard_kill(tmp_path):
    """Simulates the terminal being closed: no close(), no atexit."""
    path = str(tmp_path / "graph_db")
    child = _run_child(
        "import os, sys; from threatgraph.db import get_store; "
        "get_store(sys.argv[1]).query('UNWIND range(1, 500) AS i CREATE (:Event {i: i})'); "
        "os._exit(0)",
        path,
    )
    assert child.returncode == 0, child.stderr
    s = GraphStore(path)
    try:
        assert s.query("MATCH (e:Event) RETURN count(e) AS n").scalar() == 500
    finally:
        s.close()


def test_streamlit_reruns_share_one_store(tmp_path):
    """Run a real Streamlit script several times; each run uses the cached store."""
    from streamlit.testing.v1 import AppTest

    app = PROJECT_ROOT / "tests" / "streamlit_probe_app.py"
    db = str(tmp_path / "graph_db")
    # Generous timeout: AppTest raises RuntimeError on timeout, which flaked once on a loaded machine.
    at = AppTest.from_file(str(app), default_timeout=90)
    at.query_params["db"] = db
    for expected in (1, 2, 3):
        at.run()
        assert not at.exception, at.exception
        assert at.markdown[0].value == f"count={expected}"
