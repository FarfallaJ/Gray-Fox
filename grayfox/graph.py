"""Render a cluster to a link graph (Graphviz / Mermaid) or a flat export (CSV /
Maltego / JSON).

Nodes are colored by Station's verdict when it's present (it arrives with the
enrichment bridge); until then the seed is highlighted and the rest are neutral.
All renderers are pure strings — no Graphviz binary required — so they're testable
and dependency-free.
"""
from __future__ import annotations

import csv
import io
import json

VERDICT_FILL = {"malicious": "#f4c7c3", "suspicious": "#fde8c8", "benign": "#cdebc5"}
SEED_FILL = "#cfe2f3"
DEFAULT_FILL = "#eeeeee"


def _node_lines(n: dict) -> list[str]:
    parts = [n["indicator"] + (" (seed)" if n.get("role") == "seed" else "")]
    hostnames = n.get("hostnames") or []
    if hostnames:
        parts.append(hostnames[0])
    if n.get("verdict"):
        parts.append(f'[{n["verdict"]}]')
    return parts


def _fill(n: dict) -> str:
    if n.get("role") == "seed":
        return SEED_FILL
    return VERDICT_FILL.get(n.get("verdict"), DEFAULT_FILL)


def _esc_dot(s) -> str:
    return str(s).replace('"', '\\"')


def to_dot(cluster: dict) -> str:
    out = [
        "digraph grayfox {",
        "  rankdir=LR;",
        '  node [shape=box, style="rounded,filled", fontname="Helvetica"];',
    ]
    for n in cluster["nodes"]:
        label = "\\n".join(_esc_dot(p) for p in _node_lines(n))
        out.append(f'  "{_esc_dot(n["indicator"])}" [label="{label}", fillcolor="{_fill(n)}"];')
    for e in cluster["edges"]:
        out.append(
            f'  "{_esc_dot(e["src"])}" -> "{_esc_dot(e["dst"])}" '
            f'[label="{_esc_dot(e["pivot"])}"];'
        )
    out.append("}")
    return "\n".join(out)


def _mermaid_label(n: dict) -> str:
    cleaned = (
        str(p).replace('"', "'").replace("[", "(").replace("]", ")")
        for p in _node_lines(n)
    )
    return "<br/>".join(cleaned)


def _mermaid_class(n: dict) -> str:
    if n.get("role") == "seed":
        return "seed"
    v = n.get("verdict")
    return v if v in ("malicious", "suspicious") else ""


def to_mermaid(cluster: dict) -> str:
    ids: dict[str, str] = {}
    out = ["graph LR"]
    for i, n in enumerate(cluster["nodes"]):
        nid = f"n{i}"
        ids[n["indicator"]] = nid
        out.append(f'  {nid}["{_mermaid_label(n)}"]')
        cls = _mermaid_class(n)
        if cls:
            out.append(f"  class {nid} {cls};")
    for e in cluster["edges"]:
        s, d = ids.get(e["src"]), ids.get(e["dst"])
        if s and d:
            out.append(f'  {s} -->|{e["pivot"]}| {d}')
    out.append("  classDef seed fill:#cfe2f3,stroke:#3b78c3;")
    out.append("  classDef malicious fill:#f4c7c3,stroke:#c0392b;")
    out.append("  classDef suspicious fill:#fde8c8,stroke:#e67e22;")
    return "\n".join(out)


def to_csv(cluster: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["src", "dst", "pivot", "confidence"])
    for e in cluster["edges"]:
        w.writerow([e["src"], e["dst"], e["pivot"], e.get("confidence", "")])
    return buf.getvalue().strip("\n")


def to_maltego_csv(cluster: dict) -> str:
    kinds = {n["indicator"]: n.get("kind", "") for n in cluster["nodes"]}
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["src", "src_type", "dst", "dst_type", "pivot", "confidence"])
    for e in cluster["edges"]:
        w.writerow([
            e["src"], kinds.get(e["src"], ""),
            e["dst"], kinds.get(e["dst"], ""),
            e["pivot"], e.get("confidence", ""),
        ])
    return buf.getvalue().strip("\n")


def to_json(cluster: dict) -> str:
    return json.dumps(cluster, indent=2)


_RENDERERS = {
    "dot": to_dot,
    "mermaid": to_mermaid,
    "csv": to_csv,
    "maltego": to_maltego_csv,
    "json": to_json,
}


def render(cluster: dict, fmt: str = "dot") -> str:
    try:
        return _RENDERERS[fmt](cluster)
    except KeyError:
        raise ValueError(f"unknown format {fmt!r}; choose from {sorted(_RENDERERS)}")
