"""Incident report export: Markdown and PDF, rendered from the same blocks.

The "Confirmed findings" section is written from the Detection records in
Relate (rule output), not from AI text; the AI's assessment is shown next to
each, labelled as such. Every AI statement keeps its label and its verified
evidence references.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fpdf import FPDF

from threatgraph.ai.assistant import Report
from threatgraph.ai.schemas import REPORT_SECTIONS
from threatgraph.ai.validate import VClaim, VRec
from threatgraph.detection.models import Detection

LABELS = {"confirmed": "CONFIRMED", "unverified": "PARTLY VERIFIED", "inferred": "INFERRED",
          "hypothesis": "HYPOTHESIS", "unsupported": "UNSUPPORTED"}
LEGEND = ("Labels: CONFIRMED = stated by a rule finding or a logged event, every reference and identifier verified "
          "in the graph; PARTLY VERIFIED = the model called it confirmed but some of what it cites or names could "
          "not be verified; INFERRED = supported by the evidence but not proven by it; HYPOTHESIS = "
          "analyst-assistant reasoning beyond the evidence; UNSUPPORTED = the model called it confirmed but it cites "
          "no valid evidence. RECOMMENDATION items are advice, not evidence.")


def _refs(c: VClaim) -> str:
    ids = [r.id for r in c.valid_refs]
    return f" (evidence: {', '.join(ids)})" if ids else ""


def _claim_line(c: VClaim) -> str:
    warn = f" [validation: {'; '.join(c.warnings)}]" if c.warnings else ""
    return f"[{LABELS[c.kind]}] {c.text}{_refs(c)}{warn}"


def _rec_line(r: VRec) -> str:
    refs = [x.id for x in r.refs if x.valid]
    s = f"[RECOMMENDATION - {r.priority.upper()}] {r.text}" + (f" (re: {', '.join(refs)})" if refs else "")
    if r.risk_warning:
        s += f" WARNING: {r.risk_warning}"
    return s


def report_blocks(report: Report, detections: list[Detection]) -> list[tuple[str, Any]]:
    """('h1'|'h2'|'p'|'note'|'li'|'row', content) blocks shared by both renderers."""
    b: list[tuple[str, Any]] = []
    run = report.run
    b.append(("h1", report.title))
    b.append(("note", f"AI-generated draft by ThreatGraph AI ({run.model}) on "
                      f"{run.created_at.astimezone(timezone.utc):%Y-%m-%d %H:%M UTC}, from evidence retrieved from the "
                      f"Relate graph ({run.evidence.get('findings', 0)} findings, "
                      f"{run.evidence.get('events_citable', 0)} citable events). Review before distribution."))
    if run.fallback_used:
        b.append(("note", f"Model fallback: {run.fallback_note}"))
    b.append(("note", LEGEND))
    b.append(("h2", "Executive summary"))
    b += [("li", _claim_line(c)) for c in report.sections["executive_summary"]] or [("p", "No statement.")]
    b.append(("h2", "Incident timeline"))
    for t in report.timeline:
        b.append(("row", [t.extra.get("time", ""), t.extra.get("stage", ""), _claim_line(t)]))
    if not report.timeline:
        b.append(("p", "No timeline entries."))
    for key in ("initial_access", "execution_persistence", "credential_compromise", "lateral_movement",
                "collection_exfiltration"):
        b.append(("h2", REPORT_SECTIONS[key]))
        b += [("li", _claim_line(c)) for c in report.sections[key]] or [("p", "Not covered by the evidence.")]
    b.append(("h2", "Affected users, hosts and IP addresses"))
    for label, refs in report.affected.items():
        b.append(("li", f"{'IPs' if label == 'ips' else label.title()}: "
                        f"{', '.join(r.id for r in refs) or 'none identified'}"))
    b.append(("h2", "Confirmed findings (rule output from Relate)"))
    assess = {r.id: a for r, a in report.assessments}
    for d in detections:
        b.append(("li", f"{d.id} [{d.severity.upper()}] {d.title} - {d.rule_id} {d.rule_name}; "
                        f"{len(d.event_ids)} supporting events."
                        + (f" AI assessment: {assess[d.id]}" if d.id in assess else "")))
    b.append(("h2", REPORT_SECTIONS["uncertainties"]))
    b += [("li", _claim_line(c)) for c in report.sections["uncertainties"]] or [("p", "None stated.")]
    b.append(("h2", "Recommended containment actions"))
    b += [("li", _rec_line(r)) for r in report.containment] or [("p", "None.")]
    b.append(("h2", "Recommended follow-up investigations"))
    b += [("li", _rec_line(r)) for r in report.follow_up] or [("p", "None.")]
    if report.suspicious_instructions:
        b.append(("h2", "Instruction-like text found in log data (ignored)"))
        b += [("li", s) for s in report.suspicious_instructions]
    if report.warnings:
        b.append(("h2", "Validation notes"))
        b += [("li", w) for w in report.warnings]
    return b


def _md_escape_cell(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def to_markdown(report: Report, detections: list[Detection]) -> str:
    out: list[str] = []
    in_table = False
    for kind, val in report_blocks(report, detections):
        if kind == "row":
            if not in_table:
                out += ["| Time (UTC) | Stage | What happened |", "|---|---|---|"]
                in_table = True
            out.append("| " + " | ".join(_md_escape_cell(x) for x in val) + " |")
            continue
        if in_table:
            out.append("")
            in_table = False
        if kind == "h1":
            out += [f"# {val}", ""]
        elif kind == "h2":
            out += ["", f"## {val}", ""]
        elif kind == "note":
            out += [f"> {val}", ""]
        elif kind == "li":
            out.append(f"- {val}")
        else:
            out += [val, ""]
    return "\n".join(out).strip() + "\n"


_ASCII = {"→": "->", "←": "<-", "–": "-", "—": "-", "…": "...", "“": '"', "”": '"', "‘": "'", "’": "'",
          "▲": "", "◆": "", "●": "", "○": "", "✓": "OK", "✗": "x", "×": "x", "•": "-", "\u00a0": " "}


def _latin1(s: Any) -> str:
    """Core PDF fonts are Latin-1: map common symbols, replace anything else visibly."""
    text = "".join(_ASCII.get(ch, ch) for ch in str(s))
    return text.encode("latin-1", "replace").decode("latin-1")


def to_pdf(report: Report, detections: list[Detection]) -> bytes:
    pdf = FPDF(format="A4")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.set_title(_latin1(report.title))
    pdf.set_creator("ThreatGraph AI")
    pdf.add_page()

    def para(text: str, size: float = 10, style: str = "", color=(30, 30, 30), indent: float = 0) -> None:
        pdf.set_font("Helvetica", style, size)
        pdf.set_text_color(*color)
        pdf.set_x(pdf.l_margin + indent)
        pdf.multi_cell(pdf.epw - indent, size * 0.5, _latin1(text), new_x="LMARGIN", new_y="NEXT")

    for kind, val in report_blocks(report, detections):
        if kind == "h1":
            para(val, 17, "B", (15, 23, 42))
            pdf.ln(2)
        elif kind == "h2":
            pdf.ln(3)
            para(val, 12.5, "B", (21, 87, 172))
            pdf.ln(1)
        elif kind == "note":
            para(val, 8.5, "I", (90, 90, 90))
            pdf.ln(1)
        elif kind == "li":
            para(f"- {val}", 9.5, indent=2)
            pdf.ln(0.8)
        elif kind == "row":
            para(f"{val[0]}  |  {val[1]}", 9, "B", indent=2)
            para(val[2], 9.5, indent=6)
            pdf.ln(0.8)
        else:
            para(val, 10)
    return bytes(pdf.output())


def report_filename(report: Report, ext: str) -> str:
    return f"threatgraph-incident-report-{datetime.now(timezone.utc):%Y%m%d-%H%M}.{ext}"
