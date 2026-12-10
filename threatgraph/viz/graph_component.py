"""Interactive graph canvas: a Streamlit bidirectional component around vis-network.

* The vis-network library is loaded from the copy bundled with the pinned
  ``pyvis`` package - no CDN, so the demo works offline.
* Python -> JS: the styled nodes/edges of a ``GraphView`` plus the selection.
* JS -> Python: trigger values ``node`` (click), ``edge`` (click) and
  ``expand`` (double-click).
* The canvas is only rebuilt when the graph's signature changes, so clicking a
  node (which reruns the script) does not reset the camera.

SECURITY: labels are drawn on a <canvas>; tooltips are built with
``textContent``. Log-derived strings are never interpreted as HTML.
"""

from __future__ import annotations

import json
from datetime import datetime
from importlib import resources
from typing import Any

import streamlit as st

from threatgraph.investigate.graph import GEdge, GNode, GraphView
from threatgraph.investigate.stages import STAGES
from threatgraph.ui.theme import COLORS, SEVERITY

# Node TYPE is encoded by shape + legend + label (colour is reserved for severity/status).
SHAPES = {
    "User": {"shape": "dot", "size": 13},
    "Host": {"shape": "box"},
    "IP": {"shape": "diamond", "size": 12},
    "Domain": {"shape": "triangle", "size": 12},
    "Process": {"shape": "ellipse"},
    "Event": {"shape": "hexagon", "size": 8},
    "Detection": {"shape": "star", "size": 15},
}
KIND_LABELS = {"User": "User", "Host": "Host", "IP": "IP address", "Domain": "Domain", "Process": "Process",
               "Event": "Event (log record)", "Detection": "Detection (finding)"}
BENIGN = {"fill": "#253042", "border": "#5d6d82", "font": "#C9D4DF"}
INFERRED_COLOR = "#fbb315"          # same amber + dashes as the 'Inferred' evidence on the Detections page
CONTEXT_EDGE = "#5d6d82"
LINK_EDGE = "#8a97a6"


def _mix(hex_color: str, into: str, amount: float) -> str:
    a = [int(hex_color[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(into[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(x * amount + y * (1 - amount)):02x}" for x, y in zip(a, b))


def _fmt(v: Any) -> str:
    if isinstance(v, datetime):
        return v.strftime("%Y-%m-%d %H:%M:%S UTC")
    if isinstance(v, list):
        return ", ".join(str(x) for x in v[:6]) + (f" (+{len(v) - 6})" if len(v) > 6 else "")
    return str(v)


def _node_tooltip(n: GNode) -> str:
    lines = [f"{KIND_LABELS.get(n.kind, n.kind)}: {n.name}"]
    if n.kind == "Process":
        lines.append(f"GUID {n.key}")
        if n.props.get("command_line"):
            lines.append(f"Command line: {n.props['command_line'][:220]}")
    elif n.kind == "Event":
        for k in ("summary", "ts"):
            if n.props.get(k) is not None:
                lines.append(_fmt(n.props[k]))
    elif n.kind == "Detection":
        lines.append(n.props.get("title", ""))
    if n.severity:
        s = SEVERITY[n.severity]
        lines.append(f"{s['icon']} {s['label']} - referenced by {len(n.detections)} detection(s): "
                     f"{', '.join(n.detections)}")
    else:
        lines.append("Not referenced by any detection")
    if n.stage:
        lines.append(f"Attack stage: {STAGES.get(n.stage, n.stage)}")
    lines.append("Click to inspect - double-click to expand")
    return "\n".join(lines)


def _edge_label(e: GEdge) -> str:
    count = e.props.get("count") or e.props.get("observations")
    label = e.type + (f" x{count}" if isinstance(count, int) and count > 1 else "")
    return label + (" (inferred)" if e.evidence == "inferred" else "")


def _edge_tooltip(e: GEdge, view: GraphView) -> str:
    a, b = view.nodes[e.source].name, view.nodes[e.target].name
    if e.evidence == "inferred":
        head = f"INFERRED - not directly observed\n{a} -{e.type}-> {b}"
    elif not e.stored:
        head = f"OBSERVED in a log record (rule-derived link, not a stored relationship)\n{a} -{e.type}-> {b}"
    else:
        head = f"Relationship in Relate\n{a} -{e.type}-> {b}"
    lines = [head]
    if e.basis:
        lines.append(e.basis[:300])
    for k in ("count", "first_seen", "last_seen", "bytes_out", "failure_count", "success_count"):
        if e.props.get(k) is not None:
            lines.append(f"{k}: {_fmt(e.props[k])}")
    if e.event_ids:
        lines.append(f"Supporting events: {_fmt(e.event_ids)}")
    if e.detections:
        lines.append(f"Cited by: {', '.join(e.detections)}")
    return "\n".join(lines)


def to_vis(view: GraphView) -> tuple[list[dict], list[dict]]:
    """Style a GraphView for vis-network. Pure function (unit-tested)."""
    nodes = []
    dim_context = view_has_attack(view)
    for n in view.nodes.values():
        style = dict(SHAPES[n.kind])
        if n.severity:
            sev = SEVERITY[n.severity]
            fill, border, font = _mix(sev["color"], COLORS["surface"], 0.28), sev["color"], COLORS["text"]
            label = f"{sev['icon']} {n.name}"
            width = 3
        else:
            fill, border, font = BENIGN["fill"], BENIGN["border"], BENIGN["font"]
            label, width = n.name, 1.5
        if not n.attack and dim_context:
            fill, border, font = _mix(fill, COLORS["bg"], 0.55), _mix(border, COLORS["bg"], 0.6), "#8B98A6"
        inside = style["shape"] in ("box", "ellipse")
        nodes.append({
            "id": n.id, "label": label[:42], "title": _node_tooltip(n), **style,
            "borderWidth": width, "borderWidthSelected": width + 1.5,
            "color": {"background": fill, "border": border,
                      "highlight": {"background": _mix(COLORS["accent"], COLORS["surface"], 0.35),
                                    "border": COLORS["accent"]},
                      "hover": {"background": _mix(fill, "#ffffff", 0.85), "border": border}},
            "font": {"color": font, "size": 16, "face": "Inter, system-ui, sans-serif",
                     **({} if inside else {"strokeWidth": 3, "strokeColor": COLORS["bg"]})},
            **({"margin": 7} if inside else {}),
            "kind": n.kind,
        })
    edges = []
    for e in view.edges.values():
        if e.evidence == "inferred":
            color, width, dashes = INFERRED_COLOR, 2, [7, 6]
        elif e.type in ("AFFECTS", "EVIDENCE"):
            color, width, dashes = LINK_EDGE, 1, [2, 4]
        elif e.attack:
            color, width, dashes = SEVERITY["critical"]["color"], 2.2, False
        else:
            color, width, dashes = CONTEXT_EDGE, 1, False
        edges.append({
            "id": e.id, "from": e.source, "to": e.target, "label": _edge_label(e), "title": _edge_tooltip(e, view),
            "arrows": {"to": {"enabled": True, "scaleFactor": 0.55}}, "dashes": dashes, "width": width,
            "color": {"color": color, "highlight": COLORS["accent"], "hover": color, "opacity": 0.9},
            "font": {"color": "#C9D4DF" if e.attack or e.evidence == "inferred" else "#8B98A6", "size": 10,
                     "strokeWidth": 4, "strokeColor": COLORS["bg"], "face": "Inter, system-ui, sans-serif"},
        })
    return nodes, edges


def view_has_attack(view: GraphView) -> bool:
    return any(e.attack for e in view.edges.values())


_KIND_ORDER = {k: i for i, k in enumerate(("User", "Host", "IP", "Domain", "Process", "Event", "Detection"))}


def _wrap(text: str, width: int = 11) -> str:
    """Break a stage name into short lines so neighbouring column headers never overlap."""
    lines, cur = [], ""
    for word in text.split():
        if cur and len(cur) + 1 + len(word) > width:
            lines.append(cur)
            cur = word
        else:
            cur = f"{cur} {word}".strip()
    return "\n".join(lines + [cur])


def stage_layout(view: GraphView, col_w: int = 158, row_h: int = 54) -> tuple[dict[str, tuple[float, float]], list[dict]]:
    """Kill-chain layout: one column per attack stage, ordered by when the stage began.

    Returns node positions and header 'text' nodes. Nodes without a stage (expanded
    neighbours, events, detections) go in the column of a staged neighbour; anything
    still unplaced goes in a final 'Related' column. Within a column, rows follow the
    average row of already-placed neighbours (one barycentre pass) to reduce crossings.
    """
    firsts: dict[str, Any] = {}
    for n in view.nodes.values():
        if n.stage and n.stage_ts and (n.stage not in firsts or n.stage_ts < firsts[n.stage]):
            firsts[n.stage] = n.stage_ts
    if not firsts:
        return {}, []
    order = sorted(firsts, key=lambda s: firsts[s])
    col = {n.id: order.index(n.stage) for n in view.nodes.values() if n.stage in firsts}
    adj: dict[str, set[str]] = {nid: set() for nid in view.nodes}
    for e in view.edges.values():
        adj[e.source].add(e.target)
        adj[e.target].add(e.source)
    changed = True
    while changed:
        changed = False
        for nid in view.nodes:
            if nid not in col:
                cols = [col[m] for m in adj[nid] if m in col]
                if cols:
                    col[nid] = min(cols)
                    changed = True
    extra = len(order)
    for nid in view.nodes:
        col.setdefault(nid, extra)
    columns: dict[int, list[str]] = {}
    for nid, c in col.items():
        columns.setdefault(c, []).append(nid)
    row: dict[str, float] = {}
    pos: dict[str, tuple[float, float]] = {}
    for c in sorted(columns):
        def key(nid: str) -> tuple:
            prev = [row[m] for m in adj[nid] if m in row]
            n = view.nodes[nid]
            return (sum(prev) / len(prev) if prev else 1e6, _KIND_ORDER.get(n.kind, 9),
                    n.stage_ts.timestamp() if n.stage_ts else 0, n.name)
        members = sorted(columns[c], key=key)
        for i, nid in enumerate(members):
            row[nid] = i - (len(members) - 1) / 2
            pos[nid] = (c * col_w, row[nid] * row_h)
    top = min(y for _, y in pos.values()) - 95
    headers = []
    for c in sorted(columns):
        label = (f"{c + 1}\n{_wrap(STAGES[order[c]])}" if c < len(order) else "\nRelated").upper()
        headers.append({"id": f"__stage_{c}", "label": label, "shape": "text", "x": c * col_w, "y": top,
                        "fixed": True, "physics": False, "chosen": False,
                        "font": {"size": 15, "color": COLORS["text_2"], "face": "Inter, system-ui, sans-serif",
                                 "bold": True}})
    return pos, headers


# --------------------------------------------------------------------------- component

def _vis_source() -> str:
    path = resources.files("pyvis") / "lib" / "vis-9.1.2" / "vis-network.min.js"
    return path.read_text(encoding="utf-8")


_JS = r"""
const VIS_SRC = __VIS_SRC__;
const POSITIONS = new Map();

function ensureVis() {
  if (!globalThis.vis || !globalThis.vis.Network) {
    const s = document.createElement('script');
    s.textContent = VIS_SRC;            // classic script: runs synchronously, defines globalThis.vis
    document.head.appendChild(s);
  }
  return globalThis.vis;
}

function tip(text) {                     // plain text only - never innerHTML
  const el = document.createElement('div');
  el.className = 'tg-tip';
  el.textContent = text;
  return el;
}

function options(layout) {
  const font = 'Inter, system-ui, -apple-system, Segoe UI, sans-serif';
  const o = {
    autoResize: true,
    interaction: { hover: true, tooltipDelay: 160, multiselect: false, navigationButtons: false,
                   keyboard: false, zoomSpeed: 0.6 },
    nodes: { font: { face: font } },
    edges: { font: { face: font, align: 'middle' }, selectionWidth: 1.5, hoverWidth: 0.6,
             arrowStrikethrough: false, smooth: { type: 'dynamic' } },
  };
  if (layout === 'stages') {             // positions computed in Python (kill-chain columns)
    o.layout = { hierarchical: { enabled: false } };
    o.physics = { enabled: false };
    o.edges.smooth = { type: 'curvedCW', roundness: 0.12 };
  } else if (layout === 'flow') {
    o.layout = { hierarchical: { enabled: true, direction: 'LR', sortMethod: 'directed', shakeTowards: 'roots',
                                 levelSeparation: 210, nodeSpacing: 78, treeSpacing: 110,
                                 blockShifting: true, edgeMinimization: true, parentCentralization: true } };
    o.physics = { enabled: false };
    o.edges.smooth = { type: 'cubicBezier', forceDirection: 'horizontal', roundness: 0.45 };
  } else {
    o.layout = { improvedLayout: true, randomSeed: 7 };
    o.physics = { enabled: true, solver: 'forceAtlas2Based',
                  forceAtlas2Based: { gravitationalConstant: -75, centralGravity: 0.012, springLength: 135,
                                      springConstant: 0.06, avoidOverlap: 0.7 },
                  stabilization: { enabled: true, iterations: 450, fit: true, updateInterval: 100 } };
  }
  return o;
}

export default function (component) {
  const { data, parentElement, setTriggerValue } = component;
  if (!data) return;
  let root = parentElement.querySelector('.tg-graph-root');
  if (!root) {
    root = document.createElement('div');
    root.className = 'tg-graph-root';
    root.innerHTML = '<div class="tg-graph-canvas"></div><div class="tg-graph-bar">' +
                     '<button type="button" data-act="fit" title="Fit the whole graph in view">Fit</button></div>';
    parentElement.appendChild(root);
    root.querySelector('[data-act=fit]').addEventListener('click', () => {
      if (root.__tg) root.__tg.network.fit({ animation: false });
    });
  }
  const canvas = root.querySelector('.tg-graph-canvas');
  const h = Math.max(380, Math.min(data.height || 640, Math.round(window.innerHeight * 0.78)));
  canvas.style.height = h + 'px';

  const vis = ensureVis();
  if (!vis || !vis.Network) { canvas.textContent = 'The graph library could not be loaded.'; return; }

  let st = root.__tg;
  if (!st || st.sig !== data.sig) {
    if (st) {
      try { Object.entries(st.network.getPositions()).forEach(([k, v]) => POSITIONS.set(k, v)); } catch (e) {}
      st.network.destroy();
    }
    const nodes = data.nodes.map((n) => {
      const o = Object.assign({}, n, { title: n.title ? tip(n.title) : undefined });
      if (data.layout === 'force' && POSITIONS.has(n.id)) { const p = POSITIONS.get(n.id); o.x = p.x; o.y = p.y; }
      return o;
    });
    const edges = data.edges.map((e) => Object.assign({}, e, { title: e.title ? tip(e.title) : undefined }));
    const network = new vis.Network(canvas, { nodes: new vis.DataSet(nodes), edges: new vis.DataSet(edges) },
                                    options(data.layout));
    const real = (id) => !String(id).startsWith('__');      // stage headers are labels, not graph nodes
    network.on('click', (p) => {
      if (p.nodes.length) { if (real(p.nodes[0])) setTriggerValue('node', p.nodes[0]); }
      else if (p.edges.length) setTriggerValue('edge', p.edges[0]);
    });
    network.on('doubleClick', (p) => { if (p.nodes.length && real(p.nodes[0])) setTriggerValue('expand', p.nodes[0]); });
    network.once('stabilizationIterationsDone', () => {
      network.setOptions({ physics: { enabled: false } });    // no continuous motion during the demo
      network.fit({ animation: false });
    });
    st = root.__tg = { network, sig: data.sig, selected: null };
    root.dataset.sig = data.sig;
    root.dataset.nodes = String(nodes.length);
    root.dataset.edges = String(edges.length);
    if (data.layout !== 'force') network.fit({ animation: false });
  }
  if (data.selected !== st.selected) {
    st.selected = data.selected;
    if (data.selected && st.network.body.data.nodes.get(data.selected)) st.network.selectNodes([data.selected], true);
    else st.network.unselectAll();
  }
}
"""

_CSS = """
.tg-graph-root { position: relative; border: 1px solid rgba(255,255,255,0.08); border-radius: 12px; overflow: hidden;
  background: radial-gradient(900px 420px at 15% 0%, rgba(51,140,237,0.07), transparent), #0E141C; }
.tg-graph-canvas { width: 100%; }
.tg-graph-bar { position: absolute; top: 8px; right: 8px; display: flex; gap: 6px; }
.tg-graph-bar button { background: #182030; color: #E6EDF3; border: 1px solid rgba(255,255,255,0.14);
  border-radius: 6px; padding: 3px 10px; font: 500 12px Inter, system-ui, sans-serif; cursor: pointer; }
.tg-graph-bar button:hover { border-color: #338CED; }
div.vis-tooltip { position: absolute; visibility: hidden; padding: 8px 10px; white-space: pre-wrap; max-width: 380px;
  font: 12px/1.45 Inter, system-ui, sans-serif; color: #E6EDF3; background: #182030;
  border: 1px solid rgba(255,255,255,0.16); border-radius: 8px; box-shadow: 0 6px 22px rgba(0,0,0,0.5);
  pointer-events: none; z-index: 10; }
"""

_component = None


def _get_component():
    global _component
    if _component is None:
        js = _JS.replace("__VIS_SRC__", json.dumps(_vis_source()))
        _component = st.components.v2.component("tg_graph_canvas", js=js, css=_CSS, isolate_styles=False)
    return _component


def _noop() -> None:
    pass


def render_graph(view: GraphView, *, selected: str | None, layout: str, height: int = 640,
                 key: str = "tg_graph") -> Any:
    """Mount the canvas. Returns the component result (``.node`` / ``.edge`` / ``.expand``)."""
    nodes, edges = to_vis(view)
    if layout == "stages":
        pos, headers = stage_layout(view)
        if pos:
            for n in nodes:
                n["x"], n["y"] = pos[n["id"]]
            nodes += headers
        else:
            layout = "flow"
    data = {"sig": f"{view.signature()}-{layout}", "nodes": nodes, "edges": edges, "layout": layout,
            "selected": selected if selected in view.nodes else None, "height": height}
    return _get_component()(key=key, data=data, on_node_change=_noop, on_edge_change=_noop,
                            on_expand_change=_noop)


def legend_html() -> str:
    def shape(kind: str) -> str:
        svg = {
            "User": '<circle cx="8" cy="8" r="6"/>',
            "Host": '<rect x="2" y="4" width="12" height="8" rx="1"/>',
            "IP": '<polygon points="8,1 15,8 8,15 1,8"/>',
            "Domain": '<polygon points="8,2 15,14 1,14"/>',
            "Process": '<ellipse cx="8" cy="8" rx="7" ry="5"/>',
            "Event": '<polygon points="4,2 12,2 15,8 12,14 4,14 1,8"/>',
            "Detection": '<polygon points="8,1 10,6 15,6 11,9.5 12.5,15 8,11.5 3.5,15 5,9.5 1,6 6,6"/>',
        }[kind]
        return (f'<svg width="16" height="16" viewBox="0 0 16 16" style="vertical-align:-3px;fill:{BENIGN["fill"]};'
                f'stroke:{BENIGN["border"]};stroke-width:1.4">{svg}</svg>')

    kinds = "".join(f'<span class="tg-lg">{shape(k)} {KIND_LABELS[k]}</span>' for k in SHAPES)
    sev = "".join(f'<span class="tg-lg"><span class="tg-sw" style="border-color:{s["color"]};'
                  f'background:{_mix(s["color"], COLORS["surface"], 0.28)}"></span>{s["icon"]} {s["label"]}</span>'
                  for k, s in SEVERITY.items() if k in ("critical", "high", "medium"))
    edges = (f'<span class="tg-lg"><span class="tg-ln" style="border-top:2px solid {SEVERITY["critical"]["color"]}">'
             f'</span>Attack path - observed in logs</span>'
             f'<span class="tg-lg"><span class="tg-ln" style="border-top:2px dashed {INFERRED_COLOR}"></span>'
             f'Inferred - not directly observed</span>'
             f'<span class="tg-lg"><span class="tg-ln" style="border-top:1px solid {CONTEXT_EDGE}"></span>'
             f'Other relationship (context)</span>')
    return ('<div class="tg-legend"><div><b>Node types</b> ' + kinds + '</div>'
            '<div><b>Involved in a detection</b> (border = highest severity) ' + sev +
            f'<span class="tg-lg"><span class="tg-sw" style="border-color:{BENIGN["border"]};'
            f'background:{BENIGN["fill"]}"></span>Not referenced by any detection</span></div>'
            '<div><b>Edges</b> ' + edges + '</div></div>')
