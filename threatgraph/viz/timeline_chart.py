"""Attack timeline chart: one swim lane per attack stage, one mark per evidence event.

Colour = severity (reserved status colours, each legend entry carries its icon
and label); marker shape = log category. Grouped repeats are drawn as a span
from first to last occurrence. Log-derived text in hover labels is escaped:
Plotly renders a subset of HTML there.
"""

from __future__ import annotations

import html

import plotly.graph_objects as go

from threatgraph.investigate.stages import STAGES, order_stages
from threatgraph.investigate.timeline import CATEGORY_LABELS, TimelineEvent
from threatgraph.ui.theme import COLORS, SEVERITY

SYMBOLS = {"auth": "circle", "process": "square", "network": "diamond", "dns": "triangle-up"}
SYMBOL_GLYPHS = {"auth": "●", "process": "■", "network": "◆", "dns": "▲"}


def _e(v: object) -> str:
    return html.escape("" if v is None else str(v))


def timeline_figure(events: list[TimelineEvent], selected: str | None = None, height: int | None = None) -> go.Figure:
    lanes = order_stages({ev.stage: min(e.ts for e in events if e.stage == ev.stage) for ev in events})
    lane_labels = [STAGES[s] for s in lanes]
    fig = go.Figure()

    # Spans for grouped rows (drawn first, beneath the markers).
    for ev in events:
        if ev.count > 1 and ev.last_ts and ev.last_ts > ev.ts:
            color = SEVERITY.get(ev.severity or "low")["color"]
            fig.add_scatter(x=[ev.ts, ev.last_ts], y=[ev.stage_label] * 2, mode="lines",
                            line=dict(color=color, width=5), opacity=0.35, hoverinfo="skip", showlegend=False)

    for sev_key, sev in SEVERITY.items():
        rows = [ev for ev in events if (ev.severity or "low") == sev_key]
        if not rows:
            continue
        # Legend-only entry with a neutral circle: the real trace mixes shapes (shape = category).
        fig.add_scatter(x=[None], y=[None], mode="markers", name=f"{sev['icon']} {sev['label'].title()}",
                        marker=dict(symbol="circle", size=11, color=sev["color"]), legendgroup=sev_key,
                        hoverinfo="skip")
        fig.add_scatter(
            x=[ev.ts for ev in rows], y=[ev.stage_label for ev in rows], mode="markers",
            name=sev["label"], legendgroup=sev_key, showlegend=False,
            marker=dict(symbol=[SYMBOLS.get(ev.category, "circle") for ev in rows],
                        size=[15 if ev.count > 1 else 11 for ev in rows], color=sev["color"],
                        line=dict(color=COLORS["surface"], width=2)),
            customdata=[[ev.event_id, _e(ev.type_label), _e(ev.source), _e(ev.destination), _e(ev.user or "-"),
                         _e(ev.host or "-"), _e(", ".join(ev.detections)),
                         f"{ev.count} events, until {ev.last_ts:%H:%M:%S}" if ev.count > 1 else "single event",
                         _e(CATEGORY_LABELS.get(ev.category, ev.category))] for ev in rows],
            hovertemplate=("<b>%{customdata[1]}</b> (%{customdata[8]})<br>%{x|%b %d %H:%M:%S} UTC - "
                           "%{customdata[7]}<br>%{customdata[2]} → %{customdata[3]}<br>"
                           "User %{customdata[4]} · Host %{customdata[5]}<br>"
                           f"{sev['icon']} {sev['label']} · %{{customdata[6]}}<br>"
                           "Event %{customdata[0]}<extra></extra>"),
        )

    if selected:
        sel = next((ev for ev in events if ev.event_id == selected), None)
        if sel:
            fig.add_scatter(x=[sel.ts], y=[sel.stage_label], mode="markers", hoverinfo="skip", showlegend=False,
                            marker=dict(symbol="circle-open", size=26, color=COLORS["accent"], line=dict(width=3)))

    fig.update_layout(
        height=height or max(260, 70 + 46 * len(lanes)), margin=dict(l=8, r=8, t=34, b=8),
        paper_bgcolor=COLORS["surface"], plot_bgcolor=COLORS["surface"], clickmode="event+select",
        font=dict(family="Inter, system-ui, sans-serif", color=COLORS["text"], size=12),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, x=0, font=dict(color=COLORS["text_2"]),
                    title=dict(text="Severity ")),
        hoverlabel=dict(bgcolor=COLORS["surface_2"], font_color=COLORS["text"], align="left"),
        xaxis=dict(showgrid=True, gridcolor=COLORS["grid"], linecolor="#474747", tickformat="%b %d<br>%H:%M",
                   color=COLORS["text_2"]),
        yaxis=dict(categoryorder="array", categoryarray=list(reversed(lane_labels)), color=COLORS["text_2"],
                   gridcolor=COLORS["grid"], showgrid=True, title=None, automargin=True),
        dragmode="pan",
    )
    return fig


def category_key() -> str:
    return " · ".join(f"{SYMBOL_GLYPHS[k]} {CATEGORY_LABELS[k]}" for k in SYMBOLS)
