"""AI investigation: evidence-grounded Q&A and an incident report, validated against Relate."""

from datetime import timezone

import streamlit as st

from threatgraph.ai.assistant import SUGGESTED_QUESTIONS, Answer, Report, ask, generate_report
from threatgraph.ai.client import AIError
from threatgraph.ai.export import report_filename, to_markdown, to_pdf
from threatgraph.ai.schemas import REPORT_SECTIONS
from threatgraph.ai.validate import Ref, VClaim, VRec
from threatgraph.config import load_settings
from threatgraph.investigate.graph import node_id
from threatgraph.ui import data, state
from threatgraph.ui.theme import SEVERITY, esc, note, page_header, section, severity_badge

LABEL = {"confirmed": "CONFIRMED", "unverified": "PARTLY VERIFIED", "inferred": "INFERRED",
         "hypothesis": "HYPOTHESIS", "unsupported": "UNSUPPORTED"}
GROUPS = [("confirmed", "Confirmed by evidence"),
          ("unverified", "Partly verified - some of what it cites could not be verified; not confirmed"),
          ("inferred", "Inferred - not directly observed"), ("hypothesis", "Hypotheses"),
          ("unsupported", "Unsupported - no valid evidence; do not rely on these")]

page_header("Investigation", "AI investigation",
            "Ask about this incident. Each answer is built only from evidence retrieved from Relate, and every "
            "finding, event and entity it cites is checked against the graph before it is shown.")

info = state.status()
if info["events"] == 0:
    st.info("No telemetry loaded. Use **Load Demo Scenario** in the sidebar, then come back to investigate.")
    st.stop()
ver = data.version()
detections = data.detections(ver)
if not detections:
    st.success("The detection rules found nothing in the loaded data, so there is no incident to investigate.")
    st.stop()
by_id = {d.id: d for d in detections}
settings = load_settings()
ss = st.session_state
ss.setdefault("ai_history", [])

req = ss.pop("ai_request", None)
if req:
    if req.get("detection") in by_id:
        ss["ai_focus"] = req["detection"]
    if req.get("question"):
        ss["ai_pending"] = req["question"]


# ------------------------------------------------------------------ rendering helpers
def ref_chip(r: Ref) -> str:
    if r.valid:
        return f'<span class="tg-ref" title="verified in the graph">✓ {esc(r.id)}</span>'
    return f'<span class="tg-ref bad" title="{esc(r.reason)}">{esc(r.id)}</span>'


def claim_html(c: VClaim, prefix: str = "") -> str:
    chips = "".join(ref_chip(r) for r in c.refs) + "".join(ref_chip(e) for e in c.entities if not e.valid)
    warn = "".join(f'<div class="vw">⚠ {esc(w)}</div>' for w in c.warnings)
    flagged = " flagged" if c.warnings and c.kind in ("inferred", "hypothesis") else ""
    return (f'<div class="tg-claim {c.kind}{flagged}"><span class="lbl">{LABEL[c.kind]}</span>{prefix}{esc(c.text)}'
            f'{"<div>" + chips + "</div>" if chips else ""}{warn}</div>')


def rec_html(r: VRec) -> str:
    chips = "".join(ref_chip(x) for x in r.refs)
    risk = f'<div class="risk">⚠ Before acting: {esc(r.risk_warning)}</div>' if r.risk_warning else ""
    warn = "".join(f'<div class="vw">⚠ {esc(w)}</div>' for w in r.warnings)
    return (f'<div class="tg-claim recommend"><span class="lbl">RECOMMENDATION · {r.priority.upper()}</span>'
            f'{esc(r.text)}{"<div>" + chips + "</div>" if chips else ""}{risk}{warn}</div>')


def open_buttons(refs: list[Ref], entities: list[Ref], key: str) -> None:
    """Evidence references as navigation: findings, timeline events, graph entities."""
    cols = st.columns(3)
    i = 0
    for r in refs:
        col = cols[i % 3]
        i += 1
        if r.kind == "finding" and r.id in by_id:
            if col.button(f"Finding {r.id}", key=f"{key}_f_{r.id}", icon=":material/gpp_maybe:", width="stretch"):
                state.open_detection(r.id)
        elif r.kind == "event":
            if col.button(f"Event {r.id}", key=f"{key}_e_{r.id}", icon=":material/timeline:", width="stretch"):
                state.open_timeline(event=r.id)
    for e in entities:
        col = cols[i % 3]
        i += 1
        if col.button(f"{e.label} {e.id}", key=f"{key}_n_{e.label}_{e.id}", icon=":material/hub:", width="stretch"):
            state.open_graph(focus=node_id(e.label, e.id))


def run_meta(run, extra: str = "") -> str:
    ev = run.evidence
    cache = run.usage.get("cache_read_input_tokens", 0)
    return (f"{run.created_at.astimezone(timezone.utc):%H:%M:%S UTC} · {esc(run.model)}"
            f"{' (via refusal fallback)' if run.fallback_used else ''} · grounded on {ev.get('findings', 0)} "
            f"findings, {ev.get('events_citable', 0)} citable events, {ev.get('raw_lines', 0)} raw log lines "
            f"(retrieved in {ev.get('retrieval_ms', 0)} ms) · answered in {run.elapsed_s:.1f}s"
            f"{f' · {cache:,} cached tokens' if cache else ''}{extra}")


def render_answer(a: Answer, idx: int) -> None:
    shaky = any("summary mentions" in w for w in a.warnings)
    st.markdown(f'<div class="tg-q">You asked<br><b>{esc(a.question)}</b></div>'
                + (f'<div class="tg-alert danger"><b>⚠ Summary contains identifiers not found in the evidence - '
                   f'do not rely on it.</b><br>{esc(a.summary)}</div>' if shaky else
                   f'<div class="tg-why">{esc(a.summary)}</div>'), unsafe_allow_html=True)
    fallback_alert(a.run)
    if a.warnings:
        st.markdown('<div class="tg-alert"><b>Validation</b><br>' + "<br>".join(esc(w) for w in a.warnings)
                    + "</div>", unsafe_allow_html=True)
    if a.suspicious_instructions:
        st.markdown('<div class="tg-alert danger"><b>Instruction-like text found inside log data - ignored by the '
                    'assistant.</b> This may be an attempt to manipulate analysis tools:<br>'
                    + "<br>".join(f"<code>{esc(s)}</code>" for s in a.suspicious_instructions) + "</div>",
                    unsafe_allow_html=True)
    for kind, title in GROUPS:
        items = [c for c in a.claims if c.kind == kind]
        if items:
            st.markdown(f'<div class="tg-note" style="margin:10px 0 0 0">{title}</div>'
                        + "".join(claim_html(c) for c in items), unsafe_allow_html=True)
    if a.recommendations:
        st.markdown('<div class="tg-note" style="margin:10px 0 0 0">Recommendations (advice, not evidence)</div>'
                    + "".join(rec_html(r) for r in a.recommendations), unsafe_allow_html=True)
    if a.evidence_gaps:
        st.markdown('<div class="tg-note" style="margin:10px 0 2px 0">What the evidence does not show</div>'
                    + "".join(f'<div class="tg-note" style="margin:0">• {esc(g)}</div>' for g in a.evidence_gaps),
                    unsafe_allow_html=True)
    ents = list({(e.label, e.id): e for c in a.claims for e in c.entities if e.valid}.values())
    if a.references or ents:
        with st.expander(f"Open the evidence ({len(a.references)} references, {len(ents)} entities)"):
            open_buttons(a.references, ents, key=f"ai_ref_{idx}")
    if a.suggested_questions:
        cols = st.columns(len(a.suggested_questions))
        for j, (col, q) in enumerate(zip(cols, a.suggested_questions)):
            if col.button(q, key=f"ai_follow_{idx}_{j}", type="tertiary", icon=":material/subdirectory_arrow_right:"):
                ss["ai_pending"] = q
                st.rerun()
    st.caption(run_meta(a.run))


def fallback_alert(run) -> None:
    if run.fallback_used:
        st.markdown(f'<div class="tg-alert"><b>Model fallback.</b> {esc(run.fallback_note)}</div>',
                    unsafe_allow_html=True)


def ai_error(exc: AIError) -> None:
    st.error(exc.message + (" You can retry." if exc.retryable else ""), icon=":material/error:")


# ------------------------------------------------------------------ configuration banner
if not settings.ai_configured:
    st.markdown(
        '<div class="tg-alert"><b>The AI assistant is not configured.</b> Add an Anthropic API key to '
        '<code>.env</code> in the project folder:<br><code>ANTHROPIC_API_KEY=sk-ant-...</code><br>'
        'Create one in the Anthropic Console (console.anthropic.com → API Keys), then restart the app. '
        'A Claude Code login or a Claude Pro/Max subscription does not provide API access. '
        'Everything else in ThreatGraph works without a key, and the evidence the assistant would use is '
        'shown in the third tab.</div>', unsafe_allow_html=True)

tab_ask, tab_report, tab_evidence = st.tabs(["Investigate", "Incident report", "Evidence supplied to Claude"])

# ------------------------------------------------------------------ Q&A
with tab_ask:
    left, right = st.columns([2.6, 1], gap="medium")
    with right:
        section("Ask about")
        focus_opts = ["__all__"] + [d.id for d in detections]
        if ss.get("ai_focus") not in focus_opts:
            ss["ai_focus"] = "__all__"
        focus = st.selectbox("Focus", focus_opts, key="ai_focus", label_visibility="collapsed",
                             format_func=lambda i: "The whole incident" if i == "__all__" else
                             f"{SEVERITY[by_id[i].severity]['icon']} {by_id[i].title[:48]}")
        focus = None if focus == "__all__" else focus
        section("Suggested questions")
        for i, q in enumerate(SUGGESTED_QUESTIONS):
            if st.button(q, key=f"ai_sq_{i}", width="stretch", disabled=not settings.ai_configured):
                ss["ai_pending"] = q
        if ss["ai_history"] and st.button("Clear conversation", key="ai_clear", icon=":material/delete_sweep:",
                                          type="tertiary"):
            ss["ai_history"] = []
            st.rerun()
        note("Every citation and identifier is checked against the evidence and the graph. Labels: CONFIRMED "
             "(everything it cites checked out), PARTLY VERIFIED (some of it did not), INFERRED (supported, not "
             "proven), HYPOTHESIS (the assistant's reasoning), UNSUPPORTED (no valid evidence). Struck-out chips "
             "failed validation.")

    with left:
        with st.form("ai_form", clear_on_submit=True, border=False):
            c1, c2 = st.columns([5, 1.2], vertical_alignment="bottom")
            typed = c1.text_input("Question", placeholder="e.g. How did the attacker obtain admin credentials?",
                                  key="ai_q", disabled=not settings.ai_configured)
            submitted = c2.form_submit_button("Investigate", type="primary", icon=":material/search:",
                                              width="stretch", disabled=not settings.ai_configured)
        question = ss.pop("ai_pending", None) or (typed if submitted else None)
        if question and settings.ai_configured:
            history = [{"question": a.question, "summary": a.summary} for a in ss["ai_history"]]
            with st.spinner("Retrieving evidence from Relate and asking Claude…"):
                try:
                    answer = ask(state.store(), question, history=history, detections=detections,
                                 focus_detection=focus, settings=settings)
                    ss["ai_history"] = ss["ai_history"] + [answer]
                except AIError as exc:
                    ai_error(exc)
                except ValueError as exc:
                    st.warning(str(exc))
        if not ss["ai_history"]:
            st.markdown('<div class="tg-hero"><div class="tg-eyebrow">Start an investigation</div>'
                        '<h2>Ask what happened</h2><p>Pick a suggested question or type your own. The assistant '
                        'reads the six confirmed findings, the attack timeline, the attack-path relationships and '
                        'the original log lines, and must cite them. Inferences and hypotheses are labelled; any '
                        'reference that does not exist in the graph is struck out.</p></div>', unsafe_allow_html=True)
        for idx in range(len(ss["ai_history"]) - 1, -1, -1):          # newest first
            with st.container(border=True):
                render_answer(ss["ai_history"][idx], idx)

# ------------------------------------------------------------------ report
with tab_report:
    r1, r2, r3, _ = st.columns([1.5, 1.2, 1.2, 2.5], vertical_alignment="bottom")
    if r1.button("Generate incident report" if "ai_report" not in ss else "Regenerate report", type="primary",
                 icon=":material/description:", key="ai_gen_report", disabled=not settings.ai_configured,
                 width="stretch"):
        with st.spinner("Writing the incident report from the evidence (this can take a minute)…"):
            try:
                ss["ai_report"] = generate_report(state.store(), detections=detections, settings=settings)
            except AIError as exc:
                ai_error(exc)
            except ValueError as exc:
                st.warning(str(exc))
    rep: Report | None = ss.get("ai_report")
    if rep is None:
        note("The report covers: executive summary, incident timeline, initial access, execution and persistence, "
             "credential compromise, lateral movement, collection and exfiltration, affected users/hosts/IPs, "
             "confirmed findings, inferences and uncertainties, containment and follow-up. Export as Markdown or PDF.")
    else:
        r2.download_button("Markdown", to_markdown(rep, detections), file_name=report_filename(rep, "md"),
                           mime="text/markdown", icon=":material/download:", key="ai_dl_md", width="stretch")
        r3.download_button("PDF", to_pdf(rep, detections), file_name=report_filename(rep, "pdf"),
                           mime="application/pdf", icon=":material/picture_as_pdf:", key="ai_dl_pdf", width="stretch")
        st.markdown(f'<h2 style="margin:.6rem 0 .2rem 0;font-size:1.35rem">{esc(rep.title)}</h2>'
                    f'<div class="tg-note">AI-generated draft · {run_meta(rep.run)}</div>', unsafe_allow_html=True)
        fallback_alert(rep.run)
        if rep.warnings:
            st.markdown('<div class="tg-alert"><b>Validation</b><br>' + "<br>".join(esc(w) for w in rep.warnings)
                        + "</div>", unsafe_allow_html=True)
        section(REPORT_SECTIONS["executive_summary"])
        st.markdown("".join(claim_html(c) for c in rep.sections["executive_summary"]), unsafe_allow_html=True)
        section("Incident timeline")
        st.markdown("".join(claim_html(t, prefix=f'<span class="tg-mono" style="color:#9AA7B4">'
                                              f'{esc(t.extra.get("time"))} · {esc(t.extra.get("stage"))}</span> ')
                            for t in rep.timeline) or '<div class="tg-note">No timeline entries.</div>',
                    unsafe_allow_html=True)
        for key in ("initial_access", "execution_persistence", "credential_compromise", "lateral_movement",
                    "collection_exfiltration"):
            section(REPORT_SECTIONS[key])
            items = rep.sections[key]
            st.markdown("".join(claim_html(c) for c in items) if items else
                        '<div class="tg-note">Not covered by the evidence.</div>', unsafe_allow_html=True)
        section("Affected users, hosts and IP addresses", "VERIFIED IN GRAPH")
        st.markdown("".join(f'<div class="tg-note" style="margin:2px 0">{"IPs" if k == "ips" else k.title()}: '
                            + ("".join(f'<span class="tg-chip">{esc(r.id)}</span>' for r in refs) or "none") + "</div>"
                            for k, refs in rep.affected.items()), unsafe_allow_html=True)
        section("Confirmed findings", "RULE OUTPUT")
        assess = {r.id: a for r, a in rep.assessments}
        for d in detections:
            st.markdown(f'<div class="tg-claim confirmed">{severity_badge(d.severity)} <b>{esc(d.title)}</b> '
                        f'<span class="tg-ref">✓ {esc(d.id)}</span>'
                        + (f'<div class="tg-note" style="margin:4px 0 0 0">AI assessment: {esc(assess[d.id])}</div>'
                           if d.id in assess else "") + "</div>", unsafe_allow_html=True)
        section(REPORT_SECTIONS["uncertainties"], "INFERRED", "inferred")
        st.markdown("".join(claim_html(c) for c in rep.sections["uncertainties"]) or
                    '<div class="tg-note">None stated.</div>', unsafe_allow_html=True)
        section("Recommended containment actions", "RECOMMENDATIONS", "recommend")
        st.markdown("".join(rec_html(r) for r in rep.containment), unsafe_allow_html=True)
        section("Recommended follow-up investigations", "RECOMMENDATIONS", "recommend")
        st.markdown("".join(rec_html(r) for r in rep.follow_up), unsafe_allow_html=True)

# ------------------------------------------------------------------ evidence transparency
with tab_evidence:
    pack = data.evidence(ver)
    s = pack.stats
    note(f"Retrieved from Relate in {s.get('retrieval_ms')} ms: {s.get('findings')} findings, "
         f"{s.get('relationships', 0)} attack-path relationships, {s.get('timeline_rows')} timeline rows, "
         f"{s.get('raw_lines', 0)} raw log lines, {s.get('events_citable')} citable event IDs "
         f"(~{s.get('chars', 0) // 4:,} tokens). Questions that name a host, user, IP or domain add that "
         f"entity's details. Log lines are wrapped as untrusted data.")
    st.code(pack.text, language=None, wrap_lines=True, height=520)
