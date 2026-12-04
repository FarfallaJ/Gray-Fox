"""Dedupe pivot hits into a cluster.

A cluster is nodes (unique indicators) plus edges (each labeled with the pivot that
connected it to the seed). Deduping is the whole game: one favicon pivot can return
the same IP many times, and the same host can turn up under several pivots.
Expansion is bounded by ``node_cap`` so one noisy pivot can't blow it up.

Matches the data shape in the design doc::

    {"seed": str,
     "nodes": [{"indicator", "kind", ...}],
     "edges": [{"src", "dst", "pivot", "confidence"}]}
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any


def corroborate(
    hits: list[dict], min_sources: int = 2, pivots_needing: tuple = ("pdns",)
) -> list[dict]:
    """Drop weak-pivot hits (passive DNS) unless the same indicator was seen by at
    least ``min_sources`` distinct sources. Strong pivots pass through untouched."""
    srcs: dict[str, set] = defaultdict(set)
    for h in hits:
        if h.get("pivot") in pivots_needing:
            srcs[h["indicator"]].add(h.get("source"))
    kept = []
    for h in hits:
        if h.get("pivot") in pivots_needing and len(srcs[h["indicator"]]) < min_sources:
            continue
        kept.append(h)
    return kept


def build(seed: dict, hits: list[dict], node_cap: int = 200) -> dict[str, Any]:
    seed_ind = seed["indicator"]
    nodes: dict[str, dict] = {
        seed_ind: {"indicator": seed_ind, "kind": seed["kind"], "role": "seed"}
    }
    edges: dict[tuple, dict] = {}
    capped = False

    for h in hits:
        ind = h.get("indicator")
        if not ind or ind == seed_ind:
            continue

        node = nodes.get(ind)
        if node is None:
            if len(nodes) >= node_cap:
                capped = True
                continue
            node = {"indicator": ind, "kind": h.get("kind", "ip")}
            if h.get("hostnames"):
                node["hostnames"] = sorted(set(h["hostnames"]))
            if h.get("port") is not None:
                node["ports"] = [h["port"]]
            nodes[ind] = node
        else:
            if h.get("hostnames"):
                node["hostnames"] = sorted(set(node.get("hostnames", [])) | set(h["hostnames"]))
            if h.get("port") is not None:
                node["ports"] = sorted(set(node.get("ports", [])) | {h["port"]})

        ekey = (seed_ind, ind, h["pivot"])
        if ekey not in edges:
            edges[ekey] = {
                "src": seed_ind,
                "dst": ind,
                "pivot": h["pivot"],
                "confidence": h.get("confidence", "medium"),
            }

    return {
        "seed": seed_ind,
        "nodes": list(nodes.values()),
        "edges": list(edges.values()),
        "capped": capped,
    }
