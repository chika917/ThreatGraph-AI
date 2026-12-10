"""Attack graph explorer: the Relate graph as an interactive canvas plus an inspector."""

import pandas as pd
import streamlit as st

from threatgraph.investigate.graph import split_id
from threatgraph.investigate.stages import STAGES
from threatgraph.investigate.timeline import attack_window
from threatgraph.ui import data, state
from threatgraph.ui.theme import (
    SEVERITY, chips, esc, fmt_ts, kv, link_item, note, page_header, section, severity_badge,
)
from threatgraph.viz.graph_component import KIND_LABELS, legend_html, render_graph

MODES = {"attack": "Attack path", "detection": "Detection", "entity": "Entity"}
LAYOUTS = {"auto": "Auto", "stages": "Attack stages", "flow": "Hierarchy", "force": "Force"}

page_header("Investigation", "Attack graph",
            "Users, hosts, IPs, domains, processes and events as stored in Relate. Red edges are the attack path "
            "backed by logged evidence; dashed amber edges are inferences the logs do not prove.")

info = state.status()
if info["events"] == 0:
    st.info("No telemetry loaded. Use **Load Demo Scenario** in the sidebar.")
    st.stop()

ver = data.version()
detections = data.detections(ver)
by_id = {d.id: d for d in detections}
ss = st.session_state

# ------------------------------------------------------------------ navigation requests from other pages
req = ss.pop("graph_request", None)
if req:
    ss["graph_expanded"] = []
    ss.pop("graph_edge", None)
    if req.get("detection") in by_id:
        ss["graph_mode"], ss["graph_detection"] = "detection", req["detection"]
    elif req.get("focus"):
        attack_nodes = data.graph_view(ver, "attack", None, None, (), True, False, False, False).nodes
        if detections and req["focus"] in attack_nodes:
            ss["graph_mode"] = "attack"
        else:
            ss["graph_mode"], ss["graph_entity"] = "entity", req["focus"]
    if req.get("focus"):
        ss["graph_inspect"] = req["focus"]

ss.setdefault("graph_mode", "attack" if detections else "entity")
ss.setdefault("graph_expanded", [])
if not detections and ss["graph_mode"] != "entity":
    ss["graph_mode"] = "entity"

# ------------------------------------------------------------------ controls
c1, c2, c3 = st.columns([2.1, 2.9, 1.1], vertical_alignment="bottom")
mode = c1.segmented_control("View", list(MODES), format_func=MODES.get, key="graph_mode",
                            help="Attack path: the evidence-backed chain across all findings. Detection: what one "
                                 "finding rests on. Entity: any user, host, IP or domain and its neighbours.") \
    or "attack"
if mode == "attack" and not detections:
    st.warning("No detections in this data, so there is no attack path. Explore entities instead.")
    mode = "entity"

detection_id = focus = None
if mode == "detection":
    ids = [d.id for d in detections]
    if ss.get("graph_detection") not in ids:
        ss["graph_detection"] = ids[0]
    detection_id = c2.selectbox(
        "Detection", ids, key="graph_detection",
        format_func=lambda i: f"{SEVERITY[by_id[i].severity]['icon']} {by_id[i].severity.upper()} · {by_id[i].title}")
elif mode == "entity":
    index = data.entity_index(ver)
    options = [f"{r['label']}:{r['key']}" for r in index]
    degree = {f"{r['label']}:{r['key']}": r["degree"] for r in index}
    if ss.get("graph_entity") and ss["graph_entity"] not in options:
        options.insert(0, ss["graph_entity"])          # e.g. a process opened from the timeline
    if ss.get("graph_entity") not in options:
        preferred = [o for o in options if o.startswith("Host:")] or options
        ss["graph_entity"] = max(preferred, key=lambda o: degree.get(o, 0))
    focus = c2.selectbox("Entity", options, key="graph_entity",
                         format_func=lambda o: f"{KIND_LABELS[o.split(':', 1)[0]]} · {o.split(':', 1)[1]}"
                                               + (f"  ({degree[o]} links)" if o in degree else ""))
else:
    tl = data.timeline(ver)
    win = attack_window(tl)
    c2.markdown(f'<div class="tg-stats">Evidence-backed path across <b>{len(detections)}</b> findings'
                + (f', {esc(fmt_ts(win[0]))} → {esc(fmt_ts(win[1], with_date=False))}' if win else "")
                + '. Double-click a node to expand it.</div>', unsafe_allow_html=True)

with c3.popover("Display", icon=":material/tune:", width="stretch"):
    inferred = st.toggle("Inferred links", value=True, key="graph_opt_inferred",
                         help="Dashed amber edges: rule conclusions the logs do not prove (e.g. which process "
                              "opened a connection).")
    compact = st.toggle("Compact process chains", value=True, key="graph_opt_compact",
                        help="Hide user→process and process→host edges already implied by the parent process.")
    events = st.toggle("Supporting events", value=False, key="graph_opt_events",
                       help="Add the log records (Event nodes) behind each edge - first and last few per edge.")
    det_nodes = st.toggle("Detection nodes", value=False, key="graph_opt_detnodes",
                          help="Show findings as star nodes linked to what they affect.")
    context = st.toggle("Surrounding context", value=False, key="graph_opt_context", disabled=mode != "attack",
                        help="Add a few neighbours of each attack-path entity, dimmed.")
    layout_choice = st.radio("Layout", list(LAYOUTS), format_func=LAYOUTS.get, key="graph_layout", horizontal=True)

scope = (mode, detection_id, focus)
if ss.get("_graph_scope") != scope:          # a different view starts unexpanded
    ss["_graph_scope"] = scope
    ss["graph_expanded"] = []
    ss.pop("graph_edge", None)
expanded = tuple(ss["graph_expanded"])
try:
    view = data.graph_view(ver, mode, detection_id, focus, expanded, inferred, events, det_nodes,
                           context and mode == "attack")
except ValueError as exc:
    st.error(f"Could not build this view: {exc}")
    st.stop()
shown = view.compact() if compact else view
# Stage columns tell the attack story; once unstaged nodes are added (neighbours, events,
# findings) a force layout places them better.
staged_only = mode != "entity" and not (expanded or events or det_nodes or (context and mode == "attack"))
layout = layout_choice if layout_choice != "auto" else ("stages" if staged_only else "force")

st.markdown(
    f'<div class="tg-stats"><b>{len(shown.nodes)}</b> nodes · <b>{len(shown.edges)}</b> relationships'
    f'{f" ({len(view.edges) - len(shown.edges)} implied edges hidden)" if compact and len(view.edges) != len(shown.edges) else ""}'
    f' · built from <b>{view.queries}</b> Cypher queries in <b>{view.elapsed_ms:.0f} ms</b>'
    f'{" · " + str(len(expanded)) + " expanded" if expanded else ""}</div>', unsafe_allow_html=True)

# ------------------------------------------------------------------ canvas + inspector
left, right = st.columns([2.9, 1], gap="small")
with left:
    if not shown.nodes:
        st.info("Nothing to draw for this selection.")
        result = None
    else:
        result = render_graph(shown, selected=ss.get("graph_inspect"), layout=layout, key="graph_canvas")
    st.markdown(legend_html(), unsafe_allow_html=True)
    b1, b2, _ = st.columns([1, 1, 2])
    if expanded and b1.button("Collapse all", icon=":material/unfold_less:", key="graph_collapse", width="stretch"):
        ss["graph_expanded"] = []
        st.rerun()
    if view.notes:
        with st.expander(f"View notes ({len(view.notes)})"):
            for n in view.notes:
                st.caption(n)

clicked_node = getattr(result, "node", None) if result is not None else None
clicked_edge = getattr(result, "edge", None) if result is not None else None
expand_req = getattr(result, "expand", None) if result is not None else None
if expand_req:
    if expand_req not in ss["graph_expanded"]:
        ss["graph_expanded"] = ss["graph_expanded"] + [expand_req]
    ss["graph_inspect"] = expand_req
    st.rerun()
if clicked_node:
    ss["graph_inspect"] = clicked_node
    ss.pop("graph_edge", None)
if clicked_edge:
    ss["graph_edge"] = clicked_edge


def _node_label(nid: str) -> str:
    n = shown.nodes.get(nid)
    kind, key = split_id(nid)
    name = n.name if n else key
    sev = f"{SEVERITY[n.severity]['icon']} " if n and n.severity else ""
    return f"{sev}{KIND_LABELS[kind]} · {name}"


with right:
    # ---- edge inspector
    edge = view.edges.get(ss.get("graph_edge") or "")
    if edge:
        a, b = view.nodes[edge.source], view.nodes[edge.target]
        status = ("INFERRED - not directly observed" if edge.evidence == "inferred" else
                  "OBSERVED in a log record (rule-derived link)" if not edge.stored else
                  "OBSERVED - relationship stored in Relate")
        st.markdown(f'<span class="tg-kind">Relationship</span><span class="tg-tag '
                    f'{"inferred" if edge.evidence == "inferred" else "confirmed"}">{esc(status)}</span>'
                    f'<h3 style="margin:.4rem 0 .2rem 0;font-size:1.05rem">{esc(a.name)} '
                    f'<span class="tg-mono" style="color:#9AA7B4">-{esc(edge.type)}→</span> {esc(b.name)}</h3>',
                    unsafe_allow_html=True)
        if edge.basis:
            st.markdown(f'<div class="tg-ev {"inferred" if edge.evidence == "inferred" else "direct"}">'
                        f'{esc(edge.basis)}</div>', unsafe_allow_html=True)
        props = [(k, fmt_ts(v) if hasattr(v, "strftime") else v) for k, v in edge.props.items()]
        if props:
            st.markdown(kv(props), unsafe_allow_html=True)
        if edge.detections:
            st.markdown(f'<div class="tg-note" style="margin-top:6px">Cited by {chips(edge.detections)}</div>',
                        unsafe_allow_html=True)
        if edge.event_ids:
            evs = data.events_by_id(ver, tuple(edge.event_ids[:200]))
            st.caption(f"{len(edge.event_ids)} supporting event(s) cited as evidence")
            st.dataframe(pd.DataFrame(evs)[["id", "ts", "summary"]], hide_index=True, width="stretch", height=180,
                         column_config={"ts": st.column_config.DatetimeColumn("Time (UTC)", format="MMM DD HH:mm:ss")})
        if st.button("Close relationship", key="graph_edge_close", icon=":material/close:"):
            ss.pop("graph_edge", None)
            st.rerun()
        st.divider()

    # ---- node inspector
    options = sorted(shown.nodes, key=lambda i: (not shown.nodes[i].attack, shown.nodes[i].stage_ts is None,
                                                 shown.nodes[i].stage_ts or 0, i))
    if ss.get("graph_inspect") not in options:
        ss["graph_inspect"] = options[0] if options else None
    nid = st.selectbox("Inspect node", options, key="graph_inspect", format_func=_node_label,
                       help="Or click a node in the graph.") if options else None
    if nid:
        node = shown.nodes[nid]
        det = data.node_details(ver, nid)
        sev_html = severity_badge(node.severity) if node.severity else \
            '<span class="tg-tag control">NOT REFERENCED BY ANY DETECTION</span>'
        stage = f' <span class="tg-tag control">{esc(STAGES[node.stage])}</span>' if node.stage else ""
        st.markdown(f'<span class="tg-kind">{esc(KIND_LABELS[node.kind])}</span>{sev_html}{stage}'
                    f'<h3 style="margin:.4rem 0 .1rem 0;font-size:1.1rem" class="tg-mono">{esc(node.name)}</h3>',
                    unsafe_allow_html=True)

        a1, a2 = st.columns(2)
        is_open = nid in ss["graph_expanded"]
        if a1.button("Collapse" if is_open else "Expand", key="graph_expand_btn", width="stretch",
                     icon=":material/unfold_less:" if is_open else ":material/unfold_more:",
                     disabled=node.kind == "Detection", help="Add this node's neighbours from Relate "
                                                             "(same as double-clicking it)."):
            ss["graph_expanded"] = [x for x in ss["graph_expanded"] if x != nid] if is_open \
                else ss["graph_expanded"] + [nid]
            st.rerun()
        if a2.button("Timeline", key="graph_to_timeline", icon=":material/timeline:", width="stretch",
                     disabled=not node.detections, help="Show the evidence events involving this node."):
            if node.kind == "Detection":
                state.open_timeline(detection=node.key)
            elif node.kind == "Event":
                state.open_timeline(event=node.key)
            else:
                state.open_timeline(entity=nid)

        if det["detections"]:
            section("Detections", "CONFIRMED", "confirmed")
            for did in det["detections"]:
                d = by_id[did]
                st.markdown(f'{severity_badge(d.severity)} <span style="font-size:.84rem">{esc(d.title)}</span>',
                            unsafe_allow_html=True)
                if st.button(f"Open {did}", key=f"graph_open_{did}", icon=":material/arrow_forward:",
                             type="tertiary"):
                    state.open_detection(did)
        else:
            note("No detection cites this node or any event linked to it.")

        if det.get("evidence_links"):
            section("Rule-derived links")
            st.markdown("".join(link_item(l) for l in det["evidence_links"]), unsafe_allow_html=True)

        with st.expander("Properties", expanded=node.kind in ("Process", "Event")):
            st.markdown(kv([(k, fmt_ts(v) if hasattr(v, "strftime") else v)
                            for k, v in sorted(det["props"].items())]), unsafe_allow_html=True)
            if det.get("raw"):
                st.caption("Original log record (stored byte-for-byte at ingestion)")
                st.code(det["raw"], wrap_lines=True)

        rels = det["relationships"]
        if rels:
            total = det.get("relationship_total", len(rels))
            with st.expander(f"Relationships ({len(rels)}{f' of {total}' if total > len(rels) else ''})"):
                st.dataframe(pd.DataFrame([{
                    "": "→" if r["direction"] == "out" else "←", "type": r["type"],
                    "other end": f"{r['label']} · {r['name']}",
                    "count": r["props"].get("count") or r["props"].get("observations"),
                    "last seen": r["props"].get("last_seen") or r["props"].get("ts"),
                } for r in rels]), hide_index=True, width="stretch",
                    column_config={"last seen": st.column_config.DatetimeColumn(format="MMM DD HH:mm")})
        if det["events"]:
            evs = det["events"]
            cited = sum(1 for e in evs if e["dets"])
            with st.expander(f"Events ({len(evs)}, {cited} cited as evidence)"):
                st.dataframe(pd.DataFrame([{"id": e["id"], "time": e["ts"], "summary": e["summary"],
                                            "evidence": "✓ " + ", ".join(e["dets"]) if e["dets"] else ""}
                                           for e in evs]), hide_index=True, width="stretch", height=240,
                             column_config={"time": st.column_config.DatetimeColumn(format="MMM DD HH:mm:ss")})
