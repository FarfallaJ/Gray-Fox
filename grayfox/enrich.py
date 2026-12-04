"""Station enrichment bridge for a Gray Fox cluster.

Two jobs, both using Station (the ioc_enrich toolkit) when it's importable:

1. Annotate nodes with Station's verdict / risk score (graph.py colors by these).
2. Refuse pivots that only exist because of shared CDN infrastructure. Gray Fox
   already denylists shared *nameservers* at pivot time (pivots/ns.py). This is
   the IP-side counterpart: a Cloudflare / Akamai / Fastly IP fronts millions of
   unrelated sites, so an edge landing on one is not evidence of shared
   ownership. Such nodes are flagged non-attributable (shared_infra) and their
   edges are refused — kept for transparency with confidence dropped to "none",
   or removed outright when drop_refused=True.

Everything degrades gracefully: if Station isn't installed, cheap hostname-based
CDN detection still runs, there just are no verdicts. Enrichment is bounded by a
budget so a large cluster can't quietly spend a pile of Shodan credits.
"""
from __future__ import annotations

from typing import Any, Callable


def _load_station() -> tuple[Callable | None, Callable | None]:
    """Return (station_enrich, cdn_from_text), either may be None if unavailable."""
    enrich_fn = None
    cdn_fn = None
    try:
        from ioc_enrich.engine import enrich as enrich_fn  # type: ignore
    except Exception:  # noqa: BLE001
        enrich_fn = None
    try:
        from ioc_enrich.cdn import cdn_from_text as cdn_fn  # type: ignore
    except Exception:  # noqa: BLE001
        cdn_fn = _fallback_cdn_from_text
    return enrich_fn, cdn_fn


# Minimal fallback so CDN detection works even without Station installed.
_FALLBACK_CDN = {
    "cloudflare": "Cloudflare", "akamai": "Akamai", "fastly": "Fastly",
    "cloudfront": "Amazon CloudFront", "incapsula": "Imperva Incapsula",
    "imperva": "Imperva", "sucuri": "Sucuri", "stackpath": "StackPath",
    "bunnycdn": "BunnyCDN", "bunny.net": "BunnyCDN", "cdn77": "CDN77",
    "keycdn": "KeyCDN", "edgecast": "Edgecast", "edgio": "Edgio",
    "gcore": "Gcore", "cdnetworks": "CDNetworks",
}


def _fallback_cdn_from_text(*texts: str) -> str | None:
    blob = " ".join(t.lower() for t in texts if isinstance(t, str) and t)
    for token, label in _FALLBACK_CDN.items():
        if token in blob:
            return label
    return None


def _assess_to_dict(a: Any) -> dict:
    if a is None:
        return {}
    if hasattr(a, "to_dict"):
        try:
            return a.to_dict()
        except Exception:  # noqa: BLE001
            return {}
    if isinstance(a, dict):
        return a
    return {}


def _cdn_from_assessment(d: dict) -> str | None:
    """Pull the shared-cdn label out of a Station assessment dict, if tagged."""
    hosting = d.get("hosting") or ""
    if isinstance(hosting, str) and hosting.startswith("shared-cdn:"):
        return hosting.split(":", 1)[1]
    for t in d.get("tags") or []:
        if isinstance(t, str) and t.startswith("shared-cdn:"):
            return t.split(":", 1)[1]
    return None


def station_bridge(
    enrich_fn: Callable | None = None,
    cdn_fn: Callable | None = None,
    *,
    budget: int = 12,
    drop_refused: bool = False,
) -> Callable[[dict], dict]:
    """Build an enrich hook (cluster -> cluster) for grayfox.hunt(enrich=...).

    budget       max node enrichments (each IP enrich ~1 Shodan credit).
    drop_refused remove refused edges (and orphaned shared nodes) instead of
                 keeping them at confidence "none".
    """
    loaded_enrich, loaded_cdn = _load_station()
    enrich_fn = enrich_fn if enrich_fn is not None else loaded_enrich
    cdn_fn = cdn_fn or loaded_cdn or _fallback_cdn_from_text

    def hook(cluster: dict) -> dict:
        nodes = cluster.get("nodes", [])
        edges = cluster.get("edges", [])
        spent = 0
        verdict_counts: dict[str, int] = {}

        # Enrich IPs first (CDN is an IP concept and they carry the verdict), then
        # domains — the seed before the rest. Bounded by budget.
        def _priority(n: dict) -> tuple:
            return (0 if n.get("role") == "seed" else 1,
                    0 if n.get("kind") == "ip" else 1)

        for node in sorted(nodes, key=_priority):
            ind = node.get("indicator")
            kind = node.get("kind")
            # Cheap, free CDN check from any hostnames already on the node.
            cdn = cdn_fn(*(node.get("hostnames") or []), node.get("org") or "")
            # Authoritative enrichment (bounded, only for IP/domain nodes).
            if enrich_fn and kind in ("ip", "domain") and spent < budget:
                try:
                    d = _assess_to_dict(enrich_fn(ind))
                    spent += 1
                except Exception:  # noqa: BLE001
                    d = {}
                if d.get("verdict"):
                    node["verdict"] = d["verdict"]
                    verdict_counts[d["verdict"]] = verdict_counts.get(d["verdict"], 0) + 1
                if d.get("risk_score") is not None:
                    node["risk_score"] = d["risk_score"]
                cdn = cdn or _cdn_from_assessment(d)
            if cdn:
                node["shared_infra"] = True
                node["cdn"] = cdn
                node["attributable"] = False

        # Refuse edges that land on shared-infra nodes — not real ownership links.
        shared = {n["indicator"] for n in nodes if n.get("shared_infra")}
        refused = 0
        kept_edges = []
        for e in edges:
            if e.get("dst") in shared:
                refused += 1
                if drop_refused:
                    continue
                e["confidence"] = "none"
                e["refused"] = True
                e["reason"] = "lands on shared CDN infrastructure — not attributable"
            kept_edges.append(e)
        cluster["edges"] = kept_edges

        if drop_refused and shared:
            # Drop shared nodes that no surviving edge references (keep the seed).
            referenced = {e["src"] for e in kept_edges} | {e["dst"] for e in kept_edges}
            cluster["nodes"] = [n for n in nodes
                                if n.get("role") == "seed"
                                or not n.get("shared_infra")
                                or n["indicator"] in referenced]

        cluster["enrichment"] = {
            "station_available": bool(enrich_fn),
            "enriched": spent,
            "shared_infra_nodes": len(shared),
            "edges_refused": refused,
            "verdicts": verdict_counts,
        }
        return cluster

    return hook
