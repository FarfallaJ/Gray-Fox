"""GreyNoise enrichment — prune internet-background-noise from a cluster.

A favicon or JARM pivot will happily drag in shared CDNs, parking hosts, and mass
internet scanners. GreyNoise classifies an IP as ``noise`` (opportunistic scanner /
crawler traffic) or ``riot`` (common benign business services), which lets Gray Fox
flag those nodes so the cluster stays precise, not just large. Uses the key you
already own; the HTTP layer is injectable for offline testing.
"""
from __future__ import annotations

from typing import Any, Callable
from urllib.parse import quote

GN_COMMUNITY = "https://api.greynoise.io/v3/community"


def _default_http(url: str, headers: dict | None = None) -> Any:
    import requests

    r = requests.get(url, headers=headers or {}, timeout=20)
    if r.status_code == 404:  # IP never observed — not an error
        return {}
    r.raise_for_status()
    return r.json()


def classify(ip: str, key: str | None = None, http: Callable | None = None) -> dict:
    get = http or _default_http
    data = get(f"{GN_COMMUNITY}/{quote(str(ip), safe='')}", {"key": key} if key else None)
    return {
        "noise": bool(data.get("noise")),
        "riot": bool(data.get("riot")),
        "classification": data.get("classification"),
        "name": data.get("name"),
    }


DEFAULT_NODE_LIMIT = 10


def annotate_cluster(cluster: dict, key: str | None = None, http: Callable | None = None,
                     *, limit: int | None = DEFAULT_NODE_LIMIT, ledger: Any = None) -> dict:
    """Tag IP nodes with their GreyNoise classification and flag scanners/known
    services as ``noise`` so they can be pruned. Non-IP and seed nodes are left alone.

    GreyNoise quota is scarce, so at most ``limit`` nodes are looked up per hunt
    (``None`` = no cap), highest Station risk first, and nodes that already carry
    a GreyNoise result (from Station enrichment) are not looked up again. With a
    ``ledger`` each lookup also draws on the run's ``greynoise`` budget. Nodes left
    unchecked are counted in ``cluster["greynoise_check"]``."""
    cands = [n for n in cluster.get("nodes", [])
             if n.get("kind") == "ip" and n.get("role") != "seed"
             and "greynoise" not in n]
    cands.sort(key=lambda n: -(n.get("risk_score") or 0))  # stable: keeps hunt order on ties
    checked = 0
    not_checked = 0
    reason = None
    for n in cands:
        if limit is not None and checked >= limit:
            not_checked += 1
            reason = reason or f"per-hunt GreyNoise node limit ({limit})"
            continue
        if ledger is not None and not ledger.allow("greynoise"):
            not_checked += 1
            reason = "greynoise per-run budget spent"
            continue
        checked += 1
        try:
            info = classify(n["indicator"], key=key, http=http)
        except Exception:
            continue
        if info.get("classification") or info.get("noise") or info.get("riot"):
            n["greynoise"] = info
            if info.get("noise") or info.get("riot"):
                n["noise"] = True
    cluster["greynoise_check"] = {"checked": checked, "not_checked": not_checked}
    if not_checked:
        cluster["greynoise_check"]["reason"] = reason
    return cluster


def drop_noise(cluster: dict) -> dict:
    """Remove nodes flagged ``noise`` and any edges touching them."""
    keep = {n["indicator"] for n in cluster["nodes"] if not n.get("noise")}
    cluster["nodes"] = [n for n in cluster["nodes"] if n["indicator"] in keep]
    cluster["edges"] = [
        e for e in cluster["edges"] if e["src"] in keep and e["dst"] in keep
    ]
    return cluster
