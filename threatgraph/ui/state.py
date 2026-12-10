"""Shared app state: the GraphStore singleton and the demo load / reset actions."""

from __future__ import annotations

import streamlit as st

from threatgraph.config import load_settings
from threatgraph.db import GraphStore, GraphStoreError, StoreLockedError, get_store
from threatgraph.demo import graph_status, load_demo, reset_demo


@st.cache_resource(show_spinner=False)
def _store(path: str, timeout: float) -> GraphStore:
    return get_store(path, statement_timeout_s=timeout)


def store() -> GraphStore:
    """Process-wide store. Shows a clear, actionable error instead of a stack trace."""
    s = load_settings()
    try:
        return _store(str(s.db_path), s.statement_timeout_s)
    except StoreLockedError as exc:
        st.error(f"**Database locked.** {exc}")
        st.stop()
    except GraphStoreError as exc:
        st.error(f"**Could not open the graph database** at `{s.db_path}`: {exc}")
        st.stop()


def status() -> dict:
    return graph_status(store())


PAGES = {"dashboard": "views/dashboard.py", "detections": "views/detections.py",
         "graph": "views/graph.py", "timeline": "views/timeline.py", "assistant": "views/assistant.py"}


def open_assistant(*, detection: str | None = None, question: str | None = None) -> None:
    st.session_state["ai_request"] = {"detection": detection, "question": question}
    st.switch_page(PAGES["assistant"])


def open_detection(detection_id: str) -> None:
    st.session_state["selected_detection"] = detection_id
    st.switch_page(PAGES["detections"])


def open_graph(*, detection: str | None = None, focus: str | None = None) -> None:
    """Open the graph explorer on a detection's subgraph and/or with a node selected."""
    st.session_state["graph_request"] = {"detection": detection, "focus": focus}
    st.switch_page(PAGES["graph"])


def open_timeline(*, detection: str | None = None, entity: str | None = None, event: str | None = None) -> None:
    st.session_state["timeline_request"] = {"detection": detection, "entity": entity, "event": event}
    st.switch_page(PAGES["timeline"])


def clear_investigation_state() -> None:
    """Forget selections/filters that point at data which no longer exists (after load/reset)."""
    for k in list(st.session_state.keys()):
        if k == "selected_detection" or str(k).startswith(("graph_", "tl_", "ai_")):
            del st.session_state[k]


def flash(kind: str, message: str) -> None:
    st.session_state["_flash"] = (kind, message)


def show_flash() -> None:
    item = st.session_state.pop("_flash", None)
    if item:
        kind, msg = item
        {"success": st.success, "error": st.error, "info": st.info}.get(kind, st.info)(msg)


def run_load_demo() -> None:
    settings = load_settings()
    with st.status("Loading demo scenario...", expanded=True) as box:
        try:
            result = load_demo(store(), settings.sample_logs_dir, progress=box.write)
        except Exception as exc:  # noqa: BLE001 - surface any failure to the user
            box.update(label="Demo load failed", state="error")
            flash("error", f"Demo load failed: {exc}")
            return
        box.update(label="Demo scenario loaded", state="complete")
    r = result.detections
    msg = (f"Loaded {result.manifest['valid_events']:,} events ({len(result.ingest.issues)} malformed records "
           f"rejected) and ran 6 rules in {result.elapsed_s:.1f}s: {len(r.detections)} confirmed findings.")
    if r.errors:
        flash("error", msg + f" Rule errors: {r.errors}")
    else:
        flash("success", msg)
    clear_investigation_state()
    st.rerun()


@st.dialog("Reset demo data?")
def confirm_reset() -> None:
    st.markdown("This permanently deletes **all events, entities and findings** from the graph database and the "
                "generated sample log files. The schema is kept. You can reload the demo afterwards.")
    ok = st.checkbox("I understand this cannot be undone", key="reset_ack")
    c1, c2 = st.columns(2)
    if c1.button("Cancel", width="stretch", key="reset_cancel"):
        st.rerun()
    if c2.button("Delete everything", type="primary", width="stretch", disabled=not ok, key="reset_confirm"):
        try:
            out = reset_demo(store(), load_settings().sample_logs_dir)
            flash("info", f"Reset complete: removed {out['nodes']:,} nodes, {out['relationships']:,} relationships "
                          f"and {out['files_removed']} generated files.")
        except Exception as exc:  # noqa: BLE001
            flash("error", f"Reset failed: {exc}")
        clear_investigation_state()
        st.rerun()
