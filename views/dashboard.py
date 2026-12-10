"""Dashboard: KPIs, confirmed findings, activity chart, legitimate-activity controls."""

import streamlit as st

from threatgraph.detection.controls import run_controls
from threatgraph.detection.engine import load_detections
from threatgraph.investigate.timeline import stage_summary
from threatgraph.ui import data, state
from threatgraph.ui.theme import (
    attack_chain, chips, esc, fmt_ts, kpi, mitre_tags, note, page_header, section, severity_badge, SEVERITY,
)
from threatgraph.viz.charts import activity_figure, hourly_activity

store = state.store()
info = state.status()

page_header("Security operations", "Investigation overview",
            "Telemetry correlated in a Relate graph. Every finding below is produced by a Cypher rule and "
            "traces back to raw log records.")

# ------------------------------------------------------------------ empty state
if info["events"] == 0:
    st.markdown("""
<div class="tg-hero">
  <div class="tg-eyebrow">Get started</div>
  <h2>No telemetry loaded yet</h2>
  <p>The demo scenario generates two days of realistic corporate activity - authentication, process,
  firewall and DNS logs (~2,000 events) - with one hidden intrusion inside it. ThreatGraph ingests it into
  Relate, runs six graph detection rules and lays out the evidence.</p>
  <ul>
    <li>Phishing document &rarr; encoded PowerShell &rarr; implant &rarr; C2 beaconing</li>
    <li>Password spray &rarr; credential dump &rarr; admin account takeover</li>
    <li>Lateral movement to three servers &rarr; data staging &rarr; 2&nbsp;GB exfiltration</li>
  </ul>
  <p>It also contains legitimate admin work that <i>looks</i> suspicious, to show what the rules do not flag.</p>
</div>""", unsafe_allow_html=True)
    st.write("")
    if st.button("Load Demo Scenario", type="primary", icon=":material/play_arrow:", key="hero_load_demo"):
        state.run_load_demo()
    st.stop()

# ------------------------------------------------------------------ data
detections = load_detections(store)
counts = {s: sum(1 for d in detections if d.severity == s) for s in SEVERITY}
entities = store.query("""
MATCH (n) WHERE n:Host OR n:User OR n:IP
RETURN sum(CASE WHEN n:Host THEN 1 ELSE 0 END) AS hosts, sum(CASE WHEN n:User THEN 1 ELSE 0 END) AS users,
       sum(CASE WHEN n:IP THEN 1 ELSE 0 END) AS ips""").rows[0]
span = store.query("MATCH (e:Event) RETURN min(e.ts) AS a, max(e.ts) AS b").rows[0]
affected_hosts = sorted({h for d in detections for h in d.hosts})

# ------------------------------------------------------------------ KPIs
cols = st.columns(5)
cols[0].markdown(kpi("Events ingested", f"{info['events']:,}", f"{fmt_ts(span['a'])[:6]} - {fmt_ts(span['b'])[:6]}"),
                 unsafe_allow_html=True)
cols[1].markdown(kpi("Entities", f"{entities['hosts'] + entities['users'] + entities['ips']:,}",
                     f"{entities['hosts']} hosts · {entities['users']} users · {entities['ips']} IPs"),
                 unsafe_allow_html=True)
cols[2].markdown(kpi("Critical findings", counts["critical"], "require immediate response", "critical"),
                 unsafe_allow_html=True)
cols[3].markdown(kpi("High findings", counts["high"], "investigate today", "high"), unsafe_allow_html=True)
cols[4].markdown(kpi("Hosts affected", len(affected_hosts), ", ".join(affected_hosts) or "none"),
                 unsafe_allow_html=True)

# ------------------------------------------------------------------ attack chain
stages = [s for s in stage_summary(data.timeline(data.version())) if s["stage"] != "context"]
if stages:
    section("Attack chain", "RECONSTRUCTED FROM EVIDENCE")
    note("Stages in the order they happened, built only from events the findings below cite as evidence.")
    st.markdown(attack_chain(stages), unsafe_allow_html=True)
    g1, g2, _ = st.columns([1.3, 1.3, 4])
    if g1.button("Explore attack graph", type="primary", icon=":material/hub:", key="dash_graph", width="stretch"):
        st.switch_page(state.PAGES["graph"])
    if g2.button("Open timeline", icon=":material/timeline:", key="dash_timeline", width="stretch"):
        st.switch_page(state.PAGES["timeline"])

# ------------------------------------------------------------------ findings
section("Confirmed findings", "RULE-BASED · EVIDENCE-BACKED")
note("Produced by deterministic Cypher rules over ingested logs. AI-generated hypotheses are kept separate "
     "and never appear in this list.")
if not detections:
    st.info("Detection rules ran and found nothing in the loaded data.")
for d in detections:
    sev = SEVERITY[d.severity]
    with st.container():
        st.markdown(
            f'<div class="tg-card" style="--sev:{sev["color"]}">'
            f'{severity_badge(d.severity)} <span class="tg-mono" style="color:#9AA7B4;font-size:.78rem;'
            f'margin-left:6px">{esc(d.id)}</span>'
            f'<div class="title">{esc(d.title)}</div>'
            f'<div class="meta">{esc(d.rule_name)} · {esc(fmt_ts(d.first_seen))} → {esc(fmt_ts(d.last_seen, False))}'
            f' · {len(d.event_ids)} supporting events</div>'
            f'<div class="why">{esc(d.explanation)}</div>'
            f'<div>{chips(d.users, "user")}{chips(d.hosts, "host")}{chips(d.ips, "ip")}</div>'
            f'<div style="margin-top:4px">{mitre_tags(d.mitre)}</div></div>', unsafe_allow_html=True)
        b1, b2, _ = st.columns([1, 1, 4])
        if b1.button("Open evidence", key=f"open_{d.id}", icon=":material/arrow_forward:", width="stretch"):
            state.open_detection(d.id)
        if b2.button("Show in graph", key=f"dgraph_{d.id}", icon=":material/hub:", width="stretch"):
            state.open_graph(detection=d.id)

# ------------------------------------------------------------------ activity chart
section("Telemetry volume and detections", "OBSERVED", "control")
note("Events per hour by log source. Triangles mark the first activity of each finding (hover for details).")
table = hourly_activity(store)
st.plotly_chart(activity_figure(table, detections), width="stretch", config={"displaylogo": False},
                key="activity_chart")
with st.expander("View chart data as a table"):
    st.dataframe(table.reset_index().rename(columns={"index": "hour"}), hide_index=True, width="stretch")

# ------------------------------------------------------------------ controls
section("Control checks: legitimate activity not flagged", "PRECISION", "control")
note("Suspicious-looking but legitimate activity in the same data, measured live against the same thresholds "
     "the rules use. This is why the rules above are not just flagging everything unusual.")
for c in run_controls(store, detections):
    st.markdown(
        f'<div class="tg-control"><span class="n">{esc(c.name)}</span> &nbsp;<span class="v">✓ NOT FLAGGED</span>'
        f'<div class="m">{esc(c.activity)}</div>'
        f'<div class="m">Looks suspicious because: {esc(c.why_it_looks_suspicious)}</div>'
        f'<div class="m"><b>Measured:</b> {esc(c.measured)} &nbsp;·&nbsp; <b>Rule:</b> {esc(c.threshold)}</div>'
        f'</div>', unsafe_allow_html=True)
