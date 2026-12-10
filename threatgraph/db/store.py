"""Thread-safe access to the Relate graph database.

Relate connections are thread-affine (DB-API ``threadsafety = 1``) and a
database admits exactly one writable connection, even within one process.
Streamlit, however, serves every session and rerun on its own threads.

``GraphStore`` reconciles the two: a single dedicated worker thread opens and
owns the only connection, and every caller submits work to it through a
one-worker executor. Callers on any thread get plain Python results back;
no Relate object ever crosses a thread boundary.

The worker is a daemon thread, so the connection is still reachable from
``atexit`` and is closed cleanly when the process exits.
"""

from __future__ import annotations

import atexit
import logging
import queue
import threading
import time
from concurrent.futures import Future
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, TypeVar

import relate

log = logging.getLogger(__name__)
T = TypeVar("T")


# --------------------------------------------------------------------------- errors


class GraphStoreError(Exception):
    """Base class for every error GraphStore raises."""

    def __init__(self, message: str, *, cypher: str | None = None, cause: Exception | None = None):
        super().__init__(message)
        self.cypher = cypher
        self.neo4j_code = getattr(cause, "neo4j_code", None)
        self.retryable = bool(getattr(cause, "retryable", False))


class StoreLockedError(GraphStoreError):
    """Another process (e.g. a second app instance or the relate CLI) holds the writer lock."""


class QuerySyntaxError(GraphStoreError):
    """The statement failed to compile (syntax, unknown function, type error)."""


class ConstraintError(GraphStoreError):
    """A uniqueness or other schema constraint rejected a write."""


class QueryTimeoutError(GraphStoreError):
    """The statement exceeded the configured statement timeout."""


class WriteNotAllowedError(GraphStoreError):
    """A write was submitted through a read-only entry point."""


def _translate(exc: Exception, cypher: str | None) -> GraphStoreError:
    """Map a relate exception to the matching GraphStoreError subclass."""
    if isinstance(exc, GraphStoreError):
        return exc
    msg = str(exc)
    if "storage locked" in msg:
        return StoreLockedError(
            "The graph database is locked by another process. Close other ThreatGraph "
            "instances or relate CLI sessions writing to it, then retry.",
            cypher=cypher, cause=exc,
        )
    if "timed out" in msg:
        return QueryTimeoutError(f"Query timed out: {msg}", cypher=cypher, cause=exc)
    if isinstance(exc, relate.IntegrityError):
        return ConstraintError(f"Constraint violation: {msg}", cypher=cypher, cause=exc)
    if getattr(exc, "stage", None) == "compile" or isinstance(exc, relate.ProgrammingError):
        return QuerySyntaxError(f"Invalid Cypher: {msg}", cypher=cypher, cause=exc)
    return GraphStoreError(f"Graph database error: {msg}", cypher=cypher, cause=exc)


# --------------------------------------------------------------------------- results


@dataclass(frozen=True)
class QueryResult:
    """Rows of one statement, plus the provenance needed for evidence traceability."""

    cypher: str
    params: dict[str, Any]
    columns: list[str]
    rows: list[dict[str, Any]]
    elapsed_ms: float
    counters: dict[str, int] = field(default_factory=dict)

    def __len__(self) -> int:
        return len(self.rows)

    def scalar(self, default: Any = None) -> Any:
        """First column of the first row, or ``default`` when there are no rows."""
        if not self.rows or not self.columns:
            return default
        return self.rows[0][self.columns[0]]


def _to_plain(value: Any) -> Any:
    """Convert Relate graph values into JSON-friendly dicts/lists (recursively).

    Nodes  -> {"_kind": "node", "id", "element_id", "labels", "properties"}
    Rels   -> {"_kind": "relationship", "id", "element_id", "type",
               "start", "end", "properties"}
    Scalars (str, int, float, bool, None, datetime) pass through unchanged.
    """
    if isinstance(value, relate.Node):
        return {
            "_kind": "node",
            "id": value.id,
            "element_id": value.element_id,
            "labels": list(value.labels),
            "properties": {k: _to_plain(v) for k, v in dict(value).items()},
        }
    if isinstance(value, relate.Relationship):
        return {
            "_kind": "relationship",
            "id": value.id,
            "element_id": value.element_id,
            "type": value.type,
            "start": value.start_node,  # integer node id
            "end": value.end_node,
            "properties": {k: _to_plain(v) for k, v in dict(value).items()},
        }
    if isinstance(value, relate.Path):
        return {
            "_kind": "path",
            "nodes": [_to_plain(n) for n in value.nodes],
            "relationships": [_to_plain(r) for r in value.relationships],
        }
    if isinstance(value, dict):
        return {k: _to_plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_plain(v) for v in value]
    return value


# --------------------------------------------------------------------------- worker


class _Worker:
    """One daemon thread that runs submitted callables in order.

    A daemon thread (unlike ``ThreadPoolExecutor``'s workers, which Python
    stops before ``atexit`` handlers run) is still alive during ``atexit``,
    so the connection can be closed cleanly when the process exits.
    """

    _STOP = object()

    def __init__(self, name: str):
        self._jobs: queue.Queue = queue.Queue()
        self._thread = threading.Thread(target=self._loop, name=name, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while True:
            item = self._jobs.get()
            if item is self._STOP:
                return
            fn, fut = item
            if not fut.set_running_or_notify_cancel():
                continue
            try:
                fut.set_result(fn())
            except BaseException as exc:  # noqa: BLE001 - delivered to the caller
                fut.set_exception(exc)

    def submit(self, fn: Callable[[], T]) -> Future:
        fut: Future = Future()
        self._jobs.put((fn, fut))
        return fut

    def on_worker_thread(self) -> bool:
        return threading.current_thread() is self._thread

    def stop(self, timeout: float = 10.0) -> None:
        self._jobs.put(self._STOP)
        self._thread.join(timeout)


# --------------------------------------------------------------------------- store


class GraphStore:
    """Single-connection, thread-safe facade over a Relate database.

    Use ``get_store(path)`` rather than constructing this directly, so a
    process never tries to open the same database twice (Relate would refuse
    the second writer with ``storage locked``).
    """

    def __init__(self, db_path: str | Path, *, statement_timeout_s: float | None = 30.0):
        self.db_path = str(db_path)
        self._timeout = statement_timeout_s
        self._conn: relate.Connection | None = None
        self._closed = False
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._worker = _Worker(name=f"relate-worker:{Path(self.db_path).name}")
        # Open on the worker thread so the connection is bound to it.
        try:
            self._submit(self._open)
        except Exception:
            self._closed = True
            self._worker.stop()
            raise

    # ---- worker-thread internals ------------------------------------------------

    def _open(self) -> None:
        try:
            conn = relate.connect(self.db_path)
        except Exception as exc:  # noqa: BLE001 - translated below
            raise _translate(exc, None) from exc
        if self._timeout:
            conn.statement_timeout = self._timeout
        self._conn = conn
        log.info("Relate connection opened on %s (%s)", self.db_path, threading.current_thread().name)

    def _require_conn(self) -> relate.Connection:
        if self._conn is None:
            raise GraphStoreError("Graph database connection is not open.")
        return self._conn

    def _run(self, cypher: str, params: dict[str, Any]) -> QueryResult:
        conn = self._require_conn()
        start = time.perf_counter()
        try:
            cur = conn.execute(cypher, params)
            columns = [d[0] for d in cur.description] if cur.description else []
            rows = [{k: _to_plain(row[k]) for k in row.keys()} for row in cur]
            raw_counters = cur.consume().counters or {}
            counters = {k: v for k, v in raw_counters.items() if isinstance(v, int) and v}
        except Exception as exc:  # noqa: BLE001 - translated below
            raise _translate(exc, cypher) from exc
        elapsed = (time.perf_counter() - start) * 1000
        return QueryResult(cypher, params, columns, rows, elapsed, counters)

    def _submit(self, fn: Callable[..., T], *args: Any) -> T:
        if self._closed:
            raise GraphStoreError("GraphStore is closed.")
        if self._worker.on_worker_thread():
            # Re-entrant call (e.g. from inside transaction work) would deadlock.
            raise GraphStoreError("GraphStore methods cannot be called from inside a transaction; use run().")
        return self._worker.submit(lambda: fn(*args)).result()

    # ---- public API -------------------------------------------------------------

    def query(self, cypher: str, params: dict[str, Any] | None = None) -> QueryResult:
        """Run any single statement (read or write) in autocommit mode."""
        return self._submit(self._run, cypher, dict(params or {}))

    def read(self, cypher: str, params: dict[str, Any] | None = None) -> QueryResult:
        """Run a statement only if Relate's planner classifies it as read-only.

        Used for analyst-supplied Cypher so an exploration query can never
        modify the evidence graph.
        """
        params = dict(params or {})

        def _guarded() -> QueryResult:
            conn = self._require_conn()
            try:
                kind = conn.classify(cypher, params).query_type
            except Exception as exc:  # noqa: BLE001
                raise _translate(exc, cypher) from exc
            if kind != "r":
                raise WriteNotAllowedError(
                    f"Only read queries are allowed here (statement classified as '{kind}').",
                    cypher=cypher,
                )
            return self._run(cypher, params)

        return self._submit(_guarded)

    def transaction(self, work: Callable[[Callable[[str, dict[str, Any] | None], QueryResult]], T]) -> T:
        """Run ``work(run)`` atomically; any exception rolls everything back.

        ``work`` receives a ``run(cypher, params)`` function and executes on
        the worker thread, so it must not call back into this store.
        """

        def _tx() -> T:
            conn = self._require_conn()
            conn.autocommit = False
            try:
                result = work(lambda c, p=None: self._run(c, dict(p or {})))
                conn.commit()
                return result
            except Exception as exc:
                try:
                    conn.rollback()
                except Exception:  # noqa: BLE001 - keep the original error
                    log.exception("Rollback failed")
                raise _translate(exc, None) from exc
            finally:
                conn.autocommit = True

        return self._submit(_tx)

    def health(self) -> dict[str, Any]:
        """Cheap liveness check with node/relationship counts."""
        nodes = self.query("MATCH (n) RETURN count(n) AS n").scalar(0)
        rels = self.query("MATCH ()-[r]->() RETURN count(r) AS n").scalar(0)
        return {"ok": True, "path": self.db_path, "nodes": nodes, "relationships": rels}

    def close(self) -> None:
        if self._closed:
            return

        def _close() -> None:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

        try:
            self._worker.submit(_close).result(timeout=10)
        finally:
            self._closed = True
            self._worker.stop()
            log.info("Relate connection closed on %s", self.db_path)

    @property
    def closed(self) -> bool:
        return self._closed


# --------------------------------------------------------------------------- registry

_registry: dict[str, GraphStore] = {}
_registry_lock = threading.Lock()


def get_store(db_path: str | Path, *, statement_timeout_s: float | None = 30.0) -> GraphStore:
    """Return the process-wide GraphStore for ``db_path``, opening it once."""
    key = db_path if str(db_path) == ":memory:" else str(Path(db_path).resolve())
    with _registry_lock:
        store = _registry.get(key)
        if store is None or store.closed:
            store = GraphStore(key, statement_timeout_s=statement_timeout_s)
            _registry[key] = store
        return store


def close_all() -> None:
    with _registry_lock:
        for store in _registry.values():
            store.close()
        _registry.clear()


atexit.register(close_all)
