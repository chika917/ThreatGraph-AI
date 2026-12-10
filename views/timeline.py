"""Attack timeline: every event a detection cites, by stage and time, with filters and drill-down."""

from datetime import timedelta

import pandas as pd
import streamlit as st

from threatgraph.investigate.graph import split_id
from threatgraph.investigate.timeline import (
    CATEGORY_LABELS, attack_window, filter_events, group_repeats, stage_summary,
)
from threatgraph.ui import data, state
from threatgraph.ui.theme import (
    SEVERITY, attack_chain, chips, esc, fmt_ts, kv, link_item, note, page_header, section, severity_badge,
)
from threatgraph.viz.graph_component import KIND_LABELS
from threatgraph.viz.timeline_chart import category_key, timeline_figure

page_header("Investigation", "Attack timeline",
            "Every event that a detection cites as evidence, in the order it happened. Click a mark or a row to "
            "see the evidence and jump to the graph or the finding.")

info = state.status()
if info["events"] == 0:
    st.info("No telemetry loaded. Use **Load Demo Scenario** in the sidebar.")
    st.stop()
ver = data.version()
detections = data.detections(ver)
by_id = {d.id: d for d in detections}
raw_events = data.timeline(ver)
if not raw_events:
    st.success("No detections fired on this data, so there is no attack timeline: no event is cited as evidence.")
    st.stop()
ss = st.session_state

# ------------------------------------------------------------------ requests from other pages
req = ss.pop("timeline_request", None)
if req:
    for k in ("tl_sev", "tl_cat", "tl_hosts", "tl_range", "tl_selected", "tl_det", "tl_entity"):
        ss.pop(k, None)
    if req.get("detection") in by_id:
        ss["tl_det"] = req["detection"]
    if req.get("entity"):
        ss["tl_entity"] = req["entity"]
    if req.get("event"):
        ss["tl_selected"] = req["event"]

# ------------------------------------------------------------------ attack chain summary
st.markdown(attack_chain([s for s in stage_summary(raw_events) if s["stage"] != "context"]), unsafe_allow_html=True)

# ------------------------------------------------------------------ filters
lo = min(e.ts for e in raw_events)
hi = max(e.last_ts or e.ts for e in raw_events)
win = attack_window(raw_events) or (lo, hi)
f1, f2, f3, f4 = st.columns([1.6, 1.9, 1.6, 1.0], vertical_alignment="bottom")
present_sev = [s for s in SEVERITY if any(e.severity == s for e in raw_events)]
sev = f1.pills("Severity", present_sev, selection_mode="multi", default=present_sev, key="tl_sev",
               format_func=lambda s: f"{SEVERITY[s]['icon']} {SEVERITY[s]['label']}")
present_cat = [c for c in CATEGORY_LABELS if any(e.category == c for e in raw_events)]
cats = f2.pills("Event category", present_cat, selection_mode="multi", default=present_cat, key="tl_cat",
                format_func=CATEGORY_LABELS.get)
hosts_all = sorted({e.host for e in raw_events if e.host})
hosts = f3.multiselect("Host", hosts_all, key="tl_hosts", placeholder="All hosts")
grouped = f4.toggle("Group repeats", value=True, key="tl_group",
                    help="Collapse identical repeated activity (e.g. 77 beacon connections) into one row.")

r1, r2 = st.columns([3, 1.6], vertical_alignment="bottom")
step = timedelta(minutes=5)
start_default = max(lo, win[0] - timedelta(minutes=10))
end_default = min(hi, win[1] + timedelta(minutes=10))
if "tl_range" not in ss:
    ss["tl_range"] = (start_default.replace(second=0, microsecond=0), end_default)
t_range = r1.slider("Time range (UTC)", min_value=lo.replace(second=0, microsecond=0), max_value=hi,
                    key="tl_range", step=step, format="MMM DD HH:mm")
det_opts = [None] + [d.id for d in detections]
if ss.get("tl_det") not in det_opts:
    ss["tl_det"] = None
det_filter = r2.selectbox("Detection", det_opts, key="tl_det",
                          format_func=lambda i: "All detections" if i is None else
                          f"{SEVERITY[by_id[i].severity]['icon']} {by_id[i].id}")
entity = ss.get("tl_entity")
if entity:
    e1, e2 = st.columns([5, 1], vertical_alignment="center")
    kind, key = split_id(entity)
    e1.markdown(f'<div class="tg-note" style="margin:0">Showing events involving {KIND_LABELS[kind].lower()} '
                f'<span class="tg-chip">{esc(key)}</span></div>', unsafe_allow_html=True)
    if e2.button("Clear", key="tl_entity_clear", icon=":material/close:"):
        ss.pop("tl_entity", None)
        st.rerun()

base = group_repeats(raw_events) if grouped else raw_events
rows = filter_events(base, severities=sev, categories=cats, hosts=hosts or None, start=t_range[0], end=t_range[1],
                     detection=det_filter, entity=entity)
outside = len(filter_events(base, severities=sev, categories=cats, hosts=hosts or None,
                            detection=det_filter, entity=entity)) - len(rows)
st.markdown(f'<div class="tg-stats"><b>{len(rows)}</b> of {len(base)} {"rows" if grouped else "events"} '
            f'({sum(r.count for r in rows)} events)'
            f'{f" · {outside} outside the time range" if outside > 0 else ""} · Marker shape: {esc(category_key())}'
            f'</div>', unsafe_allow_html=True)
if not rows:
    st.warning("No events match these filters.")
    st.stop()

# ------------------------------------------------------------------ chart + table (both selectable)
selected = ss.get("tl_selected")
row_ids = [r.event_id for r in rows]
if selected not in row_ids:
    # A grouped row is identified by its first event; map a member id to its row.
    owner = next((r.event_id for r in rows if selected in r.event_ids), None)
    selected = owner or row_ids[0]

chart = st.plotly_chart(timeline_figure(rows, selected=selected), width="stretch", on_select="rerun",
                        selection_mode="points", key="tl_chart", config={"displayModeBar": False})
points = (chart.selection.points if chart and chart.selection else []) or []
chart_pick = next((p["customdata"][0] for p in points if p.get("customdata")), None)

table = st.dataframe(pd.DataFrame([{
    "Time (UTC)": r.ts, "Stage": r.stage_label,
    "Severity": f"{SEVERITY[r.severity]['icon']} {SEVERITY[r.severity]['label']}" if r.severity else "",
    "Event type": r.type_label + (f" ×{r.count}" if r.count > 1 else ""), "Source": r.source,
    "Destination": r.destination, "User": r.user or "", "Host": r.host or "",
    "Detection": ", ".join(r.detections), "Event ID": r.event_id + (f" (+{r.count - 1})" if r.count > 1 else ""),
} for r in rows]), hide_index=True, width="stretch", height=min(420, 38 + 35 * len(rows)),
    on_select="rerun", selection_mode="single-row", key="tl_table",
    column_config={"Time (UTC)": st.column_config.DatetimeColumn(format="MMM DD HH:mm:ss"),
                   "Destination": st.column_config.TextColumn(width="medium")})
table_rows = table.selection.rows if table and table.selection else []
table_pick = row_ids[table_rows[0]] if table_rows and table_rows[0] < len(row_ids) else None

# Whichever control changed most recently wins.
if chart_pick and chart_pick != ss.get("_tl_prev_chart"):
    selected = chart_pick
elif table_pick and table_pick != ss.get("_tl_prev_table"):
    selected = table_pick
ss["_tl_prev_chart"], ss["_tl_prev_table"] = chart_pick, table_pick
if selected != ss.get("tl_selected"):
    ss["tl_selected"] = selected
    if chart_pick == selected or table_pick == selected:
        st.rerun()                      # redraw the chart with the selection ring

# ------------------------------------------------------------------ evidence for the selected row
ev = next(r for r in rows if r.event_id == selected)
st.divider()
sev_html = severity_badge(ev.severity) if ev.severity else ""
st.markdown(f'{sev_html} <span class="tg-tag control">{esc(ev.stage_label)}</span> '
            f'<span class="tg-mono" style="color:#9AA7B4;margin-left:6px">{esc(ev.event_id)}</span>'
            f'<h3 style="margin:.4rem 0 .2rem 0;font-size:1.15rem">{esc(ev.summary)}</h3>'
            f'<div class="tg-note">{esc(fmt_ts(ev.ts))}'
            f'{" → " + esc(fmt_ts(ev.last_ts)) if ev.count > 1 else ""}</div>', unsafe_allow_html=True)

left, right = st.columns([3, 2], gap="medium")
with left:
    st.markdown(kv([("Event type", ev.type_label), ("Category", CATEGORY_LABELS.get(ev.category, ev.category)),
                    ("Source", ev.source), ("Destination", ev.destination),
                    ("User(s)", ", ".join(ev.users) or "-"), ("Host", ev.host or "-"),
                    ("Events", f"{ev.count}" + (f" ({ev.event_ids[0]} … {ev.event_ids[-1]})" if ev.count > 1 else ""))]),
                unsafe_allow_html=True)
    details = data.node_details(ver, f"Event:{ev.event_id}")
    st.caption(f"Original log record of {ev.event_id} ({details['props'].get('src_file')}, line "
               f"{details['props'].get('line_no')}) - stored byte-for-byte at ingestion")
    st.code(details.get("raw") or "", wrap_lines=True)
    if ev.count > 1:
        with st.expander(f"All {ev.count} event IDs in this group"):
            st.write(", ".join(ev.event_ids))
    # Rule-derived links that rest on this event: observed facts and inferences, labelled as such.
    links = [dict(l, detection=d.id) for d in detections for l in d.evidence_links
             if l["event_id"] in ev.event_ids]
    if links:
        section("Rule-derived links from this event")
        st.markdown("".join(link_item(l) for l in links), unsafe_allow_html=True)
        if any(l["kind"] == "inferred" for l in links):
            note("Network logs never record which process opened a connection, so any process-to-connection link "
                 "is an inference, shown dashed in the graph.")

with right:
    section("Cited by", "CONFIRMED", "confirmed")
    for did in ev.detections:
        d = by_id[did]
        c1, c2, c3 = st.columns([4, 1.3, 1.3], vertical_alignment="center")
        c1.markdown(f'{severity_badge(d.severity)} <span style="font-size:.85rem">{esc(d.title)}</span>',
                    unsafe_allow_html=True)
        if c2.button("Open", key=f"tl_open_{did}", width="stretch"):
            state.open_detection(did)
        if c3.button("Graph", key=f"tl_graph_{did}", width="stretch"):
            state.open_graph(detection=did)
    section("Entities in this event")
    for i, nid in enumerate(ev.entities[:10]):
        kind, key = split_id(nid)
        if st.button(f"{KIND_LABELS[kind]} · {ev.names.get(nid, key)}", key=f"tl_ent_{i}", icon=":material/hub:",
                     width="stretch",
                     help="Open this entity in the attack graph"):
            state.open_graph(focus=nid)
