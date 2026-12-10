"""Plotly charts, styled to the dashboard tokens (validated dark palette)."""

from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go

from threatgraph.db.store import GraphStore
from threatgraph.detection.models import Detection
from threatgraph.ui.theme import COLORS, SEVERITY, SOURCE_COLORS, SOURCE_LABELS

EVENTS_BY_SOURCE = "MATCH (e:Event) RETURN e.source AS source, e.ts AS ts"


def hourly_activity(store: GraphStore) -> pd.DataFrame:
    """Event counts per hour per log source (rows: hour, columns: sources)."""
    rows = store.query(EVENTS_BY_SOURCE).rows
    if not rows:
        return pd.DataFrame()
    df = pd.DataFrame(rows)
    df["hour"] = pd.to_datetime(df["ts"], utc=True).dt.floor("h")
    table = df.pivot_table(index="hour", columns="source", values="ts", aggfunc="count", fill_value=0)
    full = pd.date_range(table.index.min(), table.index.max(), freq="h", tz="UTC")
    return table.reindex(full, fill_value=0).rename_axis("hour")[[s for s in SOURCE_COLORS if s in table.columns]]


def activity_figure(table: pd.DataFrame, detections: list[Detection]) -> go.Figure:
    fig = go.Figure()
    for source in table.columns:
        fig.add_bar(
            x=table.index, y=table[source], name=SOURCE_LABELS[source],
            marker=dict(color=SOURCE_COLORS[source], line=dict(color=COLORS["surface"], width=1)),
            hovertemplate=f"{SOURCE_LABELS[source]}: %{{y}}<extra></extra>",
        )
    if detections and not table.empty:
        top = table.sum(axis=1).max() * 1.08
        fig.add_scatter(
            x=[d.first_seen for d in detections], y=[top] * len(detections), mode="markers",
            name="Detection (first activity)",
            marker=dict(symbol="triangle-down", size=13, color=[SEVERITY[d.severity]["color"] for d in detections],
                        line=dict(color=COLORS["surface"], width=2)),
            customdata=[[d.severity.upper(), d.title] for d in detections],
            hovertemplate="<b>%{customdata[0]}</b> %{customdata[1]}<br>%{x|%b %d %H:%M:%S} UTC<extra></extra>",
        )
    fig.update_layout(
        barmode="stack", bargap=0.18, height=330, margin=dict(l=8, r=8, t=36, b=8),
        paper_bgcolor=COLORS["surface"], plot_bgcolor=COLORS["surface"],
        font=dict(family="Inter, system-ui, sans-serif", color=COLORS["text"], size=12),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, x=0, font=dict(color=COLORS["text_2"])),
        hovermode="x unified", hoverlabel=dict(bgcolor=COLORS["surface_2"], font_color=COLORS["text"]),
        xaxis=dict(showgrid=False, linecolor="#474747", tickformat="%b %d<br>%H:%M", color=COLORS["text_2"]),
        yaxis=dict(gridcolor=COLORS["grid"], zeroline=False, color=COLORS["text_2"], title="Events per hour"),
    )
    return fig
