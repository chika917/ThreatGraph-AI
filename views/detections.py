"""Detections: filterable list and full evidence drill-down for one finding."""

import json

import pandas as pd
import streamlit as st

from threatgraph.db import GraphStoreError
from threatgraph.detection.engine import load_detections
from threatgraph.ui import state
from threatgraph.ui.theme import (
    SEVERITY, chips, esc, evidence_item, fmt_ts, link_item, mitre_tags, note, page_header, section, severity_badge,
)

store = state.store()
page_header("Confirmed findings", "Detections",
            "Each finding links to its supporting events, affected entities and the exact Cypher that produced it.")

detections = load_detections(store)
if not detections:
    st.info("No findings yet. Use **Load Demo Scenario** in the sidebar to ingest data and run the rules.")
    st.stop()

# ------------------------------------------------------------------ filters + table
f1, f2 = st.columns([2, 3])
sev_filter = f1.pills("Severity", options=list(SEVERITY), selection_mode="multi", default=list(SEVERITY),
                      format_func=lambda s: SEVERITY[s]["label"], key="sev_filter")
rule_names = sorted({d.rule_name for d in detections})
rule_filter = f2.multiselect("Rule", rule_names, default=rule_names, key="rule_filter")
shown = [d for d in detections if d.severity in (sev_filter or []) and d.rule_name in rule_filter]
if not shown:
    st.warning("No findings match the filters.")
    st.stop()

df = pd.DataFrame([{
    "Severity": SEVERITY[d.severity]["icon"] + " " + SEVERITY[d.severity]["label"],
    "Finding": d.title, "Rule": d.rule_id, "First activity (UTC)": d.first_seen, "Events": len(d.event_ids),
    "Hosts": ", ".join(d.hosts), "ID": d.id,
} for d in shown])
wanted = st.session_state.get("selected_detection")
default_row = next((i for i, d in enumerate(shown) if d.id == wanted), 0)
event = st.dataframe(
    df, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
    selection_default={"selection": {"rows": [default_row], "columns": []}}, key="det_table",
    column_config={"First activity (UTC)": st.column_config.DatetimeColumn(format="MMM DD, HH:mm:ss"),
                   "Finding": st.column_config.TextColumn(width="large")},
)
rows = event.selection.rows if event and event.selection else []
d = shown[rows[0] if rows else default_row]
st.session_state["selected_detection"] = d.id

# ------------------------------------------------------------------ detail header
st.divider()
st.markdown(
    f'{severity_badge(d.severity)} <span class="tg-mono" style="color:#9AA7B4;margin-left:8px">{esc(d.id)}</span>'
    f'<h2 style="margin:.35rem 0 .2rem 0;font-size:1.35rem">{esc(d.title)}</h2>'
    f'<div class="tg-note">{esc(d.rule_id)} · {esc(d.rule_name)} · Activity {esc(fmt_ts(d.first_seen))} → '
    f'{esc(fmt_ts(d.last_seen))} · Detected {esc(fmt_ts(d.detected_at))}</div>'
    f'<div>{mitre_tags(d.mitre)}</div>', unsafe_allow_html=True)
nav1, nav2, nav3, _ = st.columns([1.2, 1.2, 1.3, 2.7])
if nav1.button("Show in attack graph", icon=":material/hub:", key=f"det_graph_{d.id}", width="stretch"):
    state.open_graph(detection=d.id)
if nav2.button("Show on timeline", icon=":material/timeline:", key=f"det_tl_{d.id}", width="stretch"):
    state.open_timeline(detection=d.id)
if nav3.button("Ask the assistant", icon=":material/psychology:", key=f"det_ai_{d.id}", width="stretch",
               help="Open the AI investigation focused on this finding."):
    state.open_assistant(detection=d.id, question=f"What evidence supports finding {d.id}, and what is "
                                                  f"inferred rather than observed?")
st.markdown(f'<div class="tg-why"><b>Why it triggered.</b> {esc(d.explanation)}</div>', unsafe_allow_html=True)

section("Affected entities")
ent_cols = st.columns(5)
for col, (label, items) in zip(ent_cols, [("Users", d.users), ("Hosts", d.hosts), ("IPs", d.ips),
                                          ("Domains", d.domains), ("Processes", d.processes)]):
    col.markdown(f'<div class="tg-note" style="margin:0">{label}</div>'
                 f'{chips(items) if items else "<span class=tg-note>none</span>"}', unsafe_allow_html=True)

# ------------------------------------------------------------------ evidence tabs
tabs = st.tabs([f"Observed evidence ({len(d.direct_evidence)})", f"Inferred ({len(d.inferred_evidence)})",
                f"Supporting events ({len(d.event_ids)})", "Cypher query"])

with tabs[0]:
    note("Facts read directly from logged events.")
    st.markdown("".join(evidence_item(x, "direct") for x in d.direct_evidence), unsafe_allow_html=True)

with tabs[1]:
    st.markdown('<span class="tg-tag inferred">INFERRED - NOT DIRECTLY OBSERVED</span>', unsafe_allow_html=True)
    note("Correlations drawn from the evidence (timing, shared identifiers, command-line references). "
         "The logs do not prove these on their own; verify before acting on them.")
    st.markdown("".join(evidence_item(x, "inferred") for x in d.inferred_evidence), unsafe_allow_html=True)
    if d.evidence_links:
        section("Entity links drawn in the attack graph")
        note("Each link the graph draws for this finding, with what supports it. Observed links are facts read "
             "from a log record; inferred links are drawn dashed.")
        st.markdown("".join(link_item(l) for l in d.evidence_links), unsafe_allow_html=True)

with tabs[2]:
    events = store.query("""
        UNWIND $ids AS id MATCH (e:Event {id: id})
        RETURN e.id AS id, e.ts AS ts, e.source AS source, e.type AS type, e.summary AS summary,
               e.src_file AS file, e.line_no AS line, e.raw AS raw
        ORDER BY e.ts""", {"ids": d.event_ids}).rows
    ev_df = pd.DataFrame(events)
    st.dataframe(ev_df[["id", "ts", "source", "type", "summary", "file", "line"]], hide_index=True, width="stretch",
                 column_config={"ts": st.column_config.DatetimeColumn("Time (UTC)", format="MMM DD, HH:mm:ss"),
                                "summary": st.column_config.TextColumn(width="large")})
    pick = st.selectbox("Show original raw log record", [e["id"] for e in events], key=f"raw_{d.id}")
    rec = next(e for e in events if e["id"] == pick)
    st.caption(f"{rec['file']}, line {rec['line']} - stored byte-for-byte at ingestion")
    st.code(rec["raw"], language="json" if rec["file"].endswith(".jsonl") else None, wrap_lines=True)

with tabs[3]:
    note("The exact statement and parameters that produced this finding. Re-running it goes through a read-only "
         "guard, so it can never modify the evidence graph.")
    st.code(d.cypher, language="cypher")
    st.markdown("**Parameters**")
    st.json(d.params, expanded=False)
    if st.button("Re-run this query (read-only)", icon=":material/replay:", key=f"rerun_{d.id}"):
        try:
            res = store.read(d.cypher, d.params)
            st.success(f"{len(res.rows)} row(s) in {res.elapsed_ms:.0f} ms")
            st.dataframe(pd.DataFrame([{k: (json.dumps(v, default=str) if isinstance(v, (list, dict)) else v)
                                        for k, v in r.items()} for r in res.rows]),
                         hide_index=True, width="stretch")
        except GraphStoreError as exc:
            st.error(str(exc))
    if d.enrichment_cypher:
        with st.expander(f"Enrichment queries ({len(d.enrichment_cypher)}) - add context, never create findings"):
            for q in d.enrichment_cypher:
                st.code(q, language="cypher")

st.download_button("Download finding as JSON", d.to_json(), file_name=f"{d.id}.json", mime="application/json",
                   icon=":material/download:", key=f"dl_{d.id}")
