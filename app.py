"""ThreatGraph AI - Streamlit entry point.

Run:  streamlit run app.py
"""

import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import streamlit as st  # noqa: E402

from threatgraph.config import load_settings  # noqa: E402
from threatgraph.ui import state  # noqa: E402
from threatgraph.ui.theme import esc, inject_css  # noqa: E402

st.set_page_config(page_title="ThreatGraph AI", page_icon=":material/hub:", layout="wide",
                   initial_sidebar_state="auto")      # open on desktop, collapsed on phones
inject_css()

pages = st.navigation([
    st.Page("views/dashboard.py", title="Dashboard", icon=":material/space_dashboard:", default=True),
    st.Page("views/detections.py", title="Detections", icon=":material/gpp_maybe:"),
    st.Page("views/graph.py", title="Attack graph", icon=":material/hub:"),
    st.Page("views/timeline.py", title="Timeline", icon=":material/timeline:"),
    st.Page("views/assistant.py", title="AI investigation", icon=":material/psychology:"),
])

with st.sidebar:
    st.markdown('<div style="display:flex;align-items:center;gap:10px;margin:-6px 0 6px 0">'
                '<span style="font-size:1.5rem">⬢</span><div><div style="font-weight:700;font-size:1.05rem">'
                'ThreatGraph AI</div><div style="color:#9AA7B4;font-size:.75rem">Graph-powered investigation '
                'on Relate</div></div></div>', unsafe_allow_html=True)
    info = state.status()
    run = info["last_run"]
    run_time = datetime.fromisoformat(run["finished_at"]).strftime("%b %d %H:%M:%S UTC") if run else "never"
    live = info["events"] > 0
    st.markdown(
        f'<div class="tg-status"><span class="tg-dot" style="background:{"#53c556" if live else "#9c9c9c"}"></span>'
        f'<b>{"Data loaded" if live else "No data loaded"}</b><br>'
        f'Events <b>{info["events"]:,}</b> · Nodes <b>{info["nodes"]:,}</b> · Rels <b>{info["relationships"]:,}</b><br>'
        f'Findings <b>{info["detections"]}</b> · Last detection run <b>{esc(run_time)}</b><br>'
        f'AI assistant <b>{"ready" if load_settings().ai_configured else "not configured (optional)"}</b></div>',
        unsafe_allow_html=True)
    st.write("")
    if st.button("Load Demo Scenario", type="primary", icon=":material/play_arrow:", width="stretch",
                 key="sidebar_load_demo", help="Generate the seeded attack dataset, ingest it into Relate and run "
                                               "all detection rules. Safe to click again."):
        state.run_load_demo()
    if st.button("Reset demo data", icon=":material/restart_alt:", width="stretch", key="sidebar_reset",
                 disabled=info["nodes"] == 0):
        state.confirm_reset()
    st.caption("Synthetic data only. External IPs/domains are reserved documentation ranges.")

state.show_flash()
pages.run()
