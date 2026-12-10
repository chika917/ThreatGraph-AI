"""Visual system: design tokens, global CSS and small HTML components.

SECURITY: every dynamic value is passed through ``esc()``. Log content
(command lines, raw records, hostnames) is attacker-controlled and must never
be rendered as markup.
"""

from __future__ import annotations

import html
from datetime import datetime
from typing import Iterable

import streamlit as st

# Tokens. Severity colors are the reserved status palette and always ship with a text label.
COLORS = {
    "bg": "#0B0F14", "surface": "#121821", "surface_2": "#182030", "border": "rgba(255,255,255,0.08)",
    "text": "#E6EDF3", "text_2": "#9AA7B4", "accent": "#338CED", "grid": "rgba(255,255,255,0.06)",
}
SEVERITY = {
    "critical": {"color": "#dc3c3d", "label": "CRITICAL", "icon": "▲"},
    "high": {"color": "#f18a59", "label": "HIGH", "icon": "◆"},
    "medium": {"color": "#fbb315", "label": "MEDIUM", "icon": "●"},
    "low": {"color": "#9c9c9c", "label": "LOW", "icon": "○"},
}
# Categorical series (validated, dark steps): fixed order, never cycled.
SOURCE_COLORS = {"auth": "#338ced", "process": "#e76624", "network": "#00a888", "dns": "#d28e05"}
SOURCE_LABELS = {"auth": "Authentication", "process": "Process (Sysmon)", "network": "Network (firewall)",
                 "dns": "DNS"}


def esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def fmt_ts(dt: datetime | None, with_date: bool = True) -> str:
    if not dt:
        return "-"
    return dt.strftime("%b %d, %H:%M:%S UTC" if with_date else "%H:%M:%S")


CSS = f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');
:root {{
  --bg: {COLORS['bg']}; --surface: {COLORS['surface']}; --surface-2: {COLORS['surface_2']};
  --border: {COLORS['border']}; --text: {COLORS['text']}; --text-2: {COLORS['text_2']}; --accent: {COLORS['accent']};
}}
html, body, [class*="css"], .stMarkdown, .stButton button, .stTextInput input {{
  font-family: 'Inter', system-ui, -apple-system, 'Segoe UI', sans-serif;
}}
code, pre, .tg-mono {{ font-family: 'JetBrains Mono', ui-monospace, Consolas, monospace !important; }}
.block-container {{ padding-top: 1.6rem; padding-bottom: 3rem; max-width: 1400px; }}
h1, h2, h3 {{ letter-spacing: -0.01em; }}
section[data-testid="stSidebar"] {{ border-right: 1px solid var(--border); }}

.tg-header h1 {{ font-size: 1.65rem; font-weight: 700; margin: 0; }}
.tg-header p {{ color: var(--text-2); margin: .25rem 0 1.1rem 0; font-size: .95rem; }}
.tg-eyebrow {{ color: var(--accent); font-size: .72rem; font-weight: 600; letter-spacing: .12em; text-transform: uppercase; }}

.tg-kpi {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; height: 100%; }}
.tg-kpi .label {{ color: var(--text-2); font-size: .74rem; font-weight: 600; letter-spacing: .06em; text-transform: uppercase; }}
.tg-kpi .value {{ font-size: 1.85rem; font-weight: 700; line-height: 1.15; margin-top: 4px; }}
.tg-kpi .sub {{ color: var(--text-2); font-size: .8rem; margin-top: 2px; }}
.tg-kpi.sev {{ border-left: 3px solid var(--sev); }}

.tg-badge {{ display: inline-flex; align-items: center; gap: 6px; padding: 2px 9px; border-radius: 999px;
  font-size: .7rem; font-weight: 700; letter-spacing: .06em; border: 1px solid var(--sev);
  color: var(--sev); background: color-mix(in srgb, var(--sev) 14%, transparent); white-space: nowrap; }}
.tg-chip {{ display: inline-block; padding: 2px 8px; margin: 2px 4px 2px 0; border-radius: 6px; font-size: .78rem;
  background: var(--surface-2); border: 1px solid var(--border); font-family: 'JetBrains Mono', monospace; }}
.tg-chip .k {{ color: var(--text-2); margin-right: 4px; font-family: 'Inter', sans-serif; font-size: .7rem; }}
.tg-mitre {{ display: inline-block; padding: 1px 7px; margin: 2px 4px 2px 0; border-radius: 4px; font-size: .72rem;
  color: var(--text-2); border: 1px solid var(--border); }}

.tg-card {{ background: var(--surface); border: 1px solid var(--border); border-left: 3px solid var(--sev);
  border-radius: 12px; padding: 14px 16px 10px 16px; margin-bottom: 6px; }}
.tg-card .title {{ font-weight: 600; font-size: 1rem; margin: 6px 0 4px 0; }}
.tg-card .meta {{ color: var(--text-2); font-size: .8rem; }}
.tg-card .why {{ color: var(--text); font-size: .86rem; margin: 6px 0; opacity: .88; }}

.tg-section {{ display: flex; align-items: baseline; gap: 10px; margin: 1.4rem 0 .2rem 0; }}
.tg-section h3 {{ margin: 0; font-size: 1.1rem; }}
.tg-tag {{ font-size: .66rem; font-weight: 700; letter-spacing: .1em; padding: 2px 8px; border-radius: 4px; }}
.tg-tag.confirmed {{ color: #53c556; border: 1px solid #53c556; }}
.tg-tag.inferred {{ color: #fbb315; border: 1px dashed #fbb315; }}
.tg-tag.control {{ color: var(--text-2); border: 1px solid var(--border); }}
.tg-note {{ color: var(--text-2); font-size: .84rem; margin-bottom: .6rem; }}

.tg-ev {{ border-radius: 8px; padding: 8px 12px; margin: 6px 0; font-size: .86rem; line-height: 1.45; }}
.tg-ev.direct {{ background: var(--surface); border: 1px solid var(--border); border-left: 3px solid #53c556; }}
.tg-ev.inferred {{ background: transparent; border: 1px dashed rgba(251,179,21,.55); }}
.tg-ev .eid {{ font-family: 'JetBrains Mono', monospace; color: var(--accent); }}

.tg-why {{ background: color-mix(in srgb, var(--accent) 10%, var(--surface)); border: 1px solid
  color-mix(in srgb, var(--accent) 35%, transparent); border-radius: 10px; padding: 12px 14px; font-size: .92rem; }}
.tg-hero {{ background: radial-gradient(1200px 300px at 10% -20%, rgba(51,140,237,.18), transparent),
  var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 28px 28px 22px 28px; }}
.tg-hero h2 {{ margin: 0 0 6px 0; font-size: 1.5rem; }}
.tg-hero p, .tg-hero li {{ color: var(--text-2); }}
.tg-status {{ font-size: .8rem; color: var(--text-2); line-height: 1.7; }}
.tg-status b {{ color: var(--text); font-weight: 600; }}
.tg-dot {{ display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; }}
.tg-control {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 10px 14px; margin-bottom: 8px; }}
.tg-control .n {{ font-weight: 600; }}
.tg-control .v {{ color: #53c556; font-size: .74rem; font-weight: 700; letter-spacing: .06em; }}
.tg-control .m {{ color: var(--text-2); font-size: .82rem; }}
@media (max-width: 640px) {{
  .block-container {{ padding-left: 16px; padding-right: 16px; }}
  .tg-kpi .value {{ font-size: 1.45rem; }}
}}
</style>
"""


def inject_css() -> None:
    st.markdown(CSS, unsafe_allow_html=True)


def page_header(eyebrow: str, title: str, subtitle: str) -> None:
    st.markdown(f'<div class="tg-header"><div class="tg-eyebrow">{esc(eyebrow)}</div>'
                f'<h1>{esc(title)}</h1><p>{esc(subtitle)}</p></div>', unsafe_allow_html=True)


def severity_badge(sev: str) -> str:
    s = SEVERITY.get(sev, SEVERITY["low"])
    return f'<span class="tg-badge" style="--sev:{s["color"]}">{s["icon"]} {s["label"]}</span>'


def kpi(label: str, value: object, sub: str = "", severity: str | None = None) -> str:
    cls, style = ("tg-kpi sev", f' style="--sev:{SEVERITY[severity]["color"]}"') if severity else ("tg-kpi", "")
    return (f'<div class="{cls}"{style}><div class="label">{esc(label)}</div>'
            f'<div class="value">{esc(value)}</div><div class="sub">{esc(sub)}</div></div>')


def chips(items: Iterable[str], key: str = "") -> str:
    k = f'<span class="k">{esc(key)}</span>' if key else ""
    return "".join(f'<span class="tg-chip">{k}{esc(i)}</span>' for i in items)


def mitre_tags(items: Iterable[str]) -> str:
    return "".join(f'<span class="tg-mitre">{esc(i)}</span>' for i in items)


def section(title: str, tag: str | None = None, tag_kind: str = "confirmed") -> None:
    t = f'<span class="tg-tag {tag_kind}">{esc(tag)}</span>' if tag else ""
    st.markdown(f'<div class="tg-section"><h3>{esc(title)}</h3>{t}</div>', unsafe_allow_html=True)


def note(text: str) -> None:
    st.markdown(f'<div class="tg-note">{esc(text)}</div>', unsafe_allow_html=True)


def evidence_item(text: str, kind: str) -> str:
    """Render one evidence line; a leading event ID ('AUTH-000212: ...') is highlighted."""
    head, sep, rest = text.partition(": ")
    if sep and head.replace(", ", "").replace("-", "").isalnum() and any(
            head.startswith(p) for p in ("AUTH-", "PROC-", "NET-", "DNS-")):
        body = f'<span class="eid">{esc(head)}</span>: {esc(rest)}'
    else:
        body = esc(text)
    return f'<div class="tg-ev {kind}">{body}</div>'
