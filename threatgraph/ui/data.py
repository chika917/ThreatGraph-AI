"""Cached reads for the investigation pages.

Every function is keyed by ``version`` (last detection run id + counts), so a
demo load or reset invalidates everything, while clicks within a page reuse
results instead of re-querying Relate. The store itself is passed through
``state.store()`` (never hashed).
"""

from __future__ import annotations

from typing import Any

import streamlit as st

from threatgraph.detection.engine import load_detections
from threatgraph.detection.models import Detection
from threatgraph.investigate import graph as G
from threatgraph.investigate import queries as Q
from threatgraph.investigate.timeline import TimelineEvent, load_timeline, stage_map
from threatgraph.ui import state


def version() -> str:
    info = state.status()
    run = info["last_run"]
    return f"{run['id'] if run else 'none'}:{info['events']}:{info['detections']}"


@st.cache_data(show_spinner=False, max_entries=8)
def detections(version: str) -> list[Detection]:
    return load_detections(state.store())


@st.cache_data(show_spinner=False, max_entries=8)
def timeline(version: str) -> list[TimelineEvent]:
    return load_timeline(state.store(), detections(version))


@st.cache_data(show_spinner=False, max_entries=64)
def graph_view(version: str, mode: str, detection_id: str | None, focus: str | None, expanded: tuple[str, ...],
               include_inferred: bool, include_events: bool, include_detection_nodes: bool,
               include_context: bool) -> G.GraphView:
    return G.build_view(state.store(), detections(version), mode=mode, detection_id=detection_id, focus=focus,
                        expanded=expanded, include_inferred=include_inferred, include_events=include_events,
                        include_detection_nodes=include_detection_nodes, include_context=include_context,
                        stage_of=stage_map(timeline(version)))


@st.cache_data(show_spinner=False, max_entries=256)
def node_details(version: str, nid: str) -> dict[str, Any]:
    return G.node_details(state.store(), nid, detections(version))


@st.cache_data(show_spinner=False, max_entries=8)
def entity_index(version: str) -> list[dict[str, Any]]:
    return G.entity_index(state.store())


@st.cache_data(show_spinner=False, max_entries=8)
def evidence(version: str):
    """The base evidence pack (what the assistant would be given), for display."""
    from threatgraph.ai.evidence import build_evidence
    return build_evidence(state.store(), "", detections(version))


@st.cache_data(show_spinner=False, max_entries=128)
def events_by_id(version: str, ids: tuple[str, ...]) -> list[dict[str, Any]]:
    return state.store().query(Q.EVENTS_BY_ID, {"ids": list(ids)}).rows
