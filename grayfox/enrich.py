"""Station enrichment bridge for a Gray Fox cluster.

Annotates nodes with Station verdicts and classifies the infrastructure a pivot
lands on, three ways (using Station's cdn.py + hosting.py tagging):

  CDN edge (Cloudflare/Akamai/Fastly)  -> REFUSE. Fronts millions of unrelated
      sites; an edge there is not evidence of shared ownership.
  Bulletproof / abuse-tolerant host    -> KEEP and flag. Co-tenancy here is a real
      signal — the other tenants are often the same actor/campaign.
  Shared / parking / VPS host          -> WEIGH. A co-tenant is a lead: kept but
      demoted to low confidence unless the co-tenant itself enriches
      malicious/suspicious (then kept as-is).

Node enrichment uses a FAST source set (skips the slow crt.sh CT lookup) and is
bounded by a budget, so hunts stay responsive. Everything degrades gracefully if
Station isn't installed (cheap hostname CDN detection still runs).
"""
from __future__ import annotations

from typing import Any, Callable

# Sources used to enrich hunt nodes: enough for a verdict + host classification
# (rdap/shodan carry the org/ASN), but NOT the slow crt.sh CT source.
_FAST_SOURCES = ["virustotal", "abuseipdb", "abusech", "otx", "greynoise",
                 "shodan", "internetdb", "rdap"]


def _load_station() -> tuple[Callable | None, Callable | None, Callable | None]:
    """Return (station_enrich, cdn_from_text, hosting_from_text); any may be None."""
    enrich_fn = None
    cdn_fn = None
    hosting_fn = None
    try:
        from ioc_enrich.engine import enrich as _enrich  # type: ignore
        enrich_fn = lambda ind: _enrich(ind, sources=_FAST_SOURCES)  # noqa: E731
    except Exception:  # noqa: BLE001
        enrich_fn = None
    try:
        from ioc_enrich.cdn import cdn_from_text as cdn_fn  # type: ignore
    except Exception:  # noqa: BLE001
        cdn_fn = _fallback_cdn_from_text
    try:
        from ioc_enrich.hosting import hosting_from_text as hosting_fn  # type: ignore
    except Exception:  # noqa: BLE001
        hosting_fn = None
    return enrich_fn, cdn_fn, hosting_fn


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
    return a if isinstance(a, dict) else {}


def _cdn_from_assessment(d: dict) -> str | None:
    for val in [d.get("hosting") or ""] + list(d.get("tags") or []):
        if isinstance(val, str) and val.startswith("shared-cdn:"):
            return val.split(":", 1)[1]
    return None


def _hosting_from_assessment(d: dict) -> tuple[str, str] | None:
    for val in [d.get("hosting") or ""] + list(d.get("tags") or []):
        if isinstance(val, str):
            if val.startswith("bulletproof:"):
                return ("bulletproof", val.split(":", 1)[1])
            if val.startswith("shared-hosting:"):
                return ("shared-hosting", val.split(":", 1)[1])
    return None


def station_bridge(
    enrich_fn: Callable | None = None,
    cdn_fn: Callable | None = None,
    hosting_fn: Callable | None = None,
    *,
    budget: int = 10,
    drop_refused: bool = False,
) -> Callable[[dict], dict]:
    """Build an enrich hook (cluster -> cluster) for grayfox.hunt(enrich=...)."""
    loaded_enrich, loaded_cdn, loaded_hosting = _load_station()
    enrich_fn = enrich_fn if enrich_fn is not None else loaded_enrich
    cdn_fn = cdn_fn or loaded_cdn or _fallback_cdn_from_text
    hosting_fn = hosting_fn or loaded_hosting  # may stay None

    def hook(cluster: dict) -> dict:
        nodes = cluster.get("nodes", [])
        edges = cluster.get("edges", [])
        spent = 0
        verdict_counts: dict[str, int] = {}
        node_class: dict[str, tuple[str, str]] = {}   # indicator -> (category, name)
        node_verdict: dict[str, str] = {}

        def _priority(n: dict) -> tuple:
            return (0 if n.get("role") == "seed" else 1,
                    0 if n.get("kind") == "ip" else 1)

        for node in sorted(nodes, key=_priority):
            ind = node.get("indicator")
            kind = node.get("kind")
            cdn = cdn_fn(*(node.get("hostnames") or []), node.get("org") or "")
            d: dict = {}
            if enrich_fn and kind in ("ip", "domain") and spent < budget:
                try:
                    d = _assess_to_dict(enrich_fn(ind))
                    spent += 1
                except Exception:  # noqa: BLE001
                    d = {}
                if d.get("verdict"):
                    node["verdict"] = d["verdict"]
                    node_verdict[ind] = d["verdict"]
                    verdict_counts[d["verdict"]] = verdict_counts.get(d["verdict"], 0) + 1
                if d.get("risk_score") is not None:
                    node["risk_score"] = d["risk_score"]
                cdn = cdn or _cdn_from_assessment(d)

            host_class = _hosting_from_assessment(d) if d else None
            if cdn:
                node_class[ind] = ("cdn", cdn)
                node["shared_infra"] = True
                node["cdn"] = cdn
                node["hosting"] = f"shared-cdn:{cdn}"
                node["attributable"] = False
            elif host_class:
                cat, name = host_class
                node_class[ind] = host_class
                node["hosting"] = f"{cat}:{name}"
                if cat == "bulletproof":
                    node["bulletproof"] = True
                    node["attributable"] = True
                else:  # shared-hosting
                    node["shared_host"] = True

        refused = leads = promoted = bulletproof_edges = 0
        kept_edges = []
        for e in edges:
            cls = node_class.get(e.get("dst"))
            cat = cls[0] if cls else None
            if cat == "cdn":
                refused += 1
                if drop_refused:
                    continue
                e["confidence"] = "none"
                e["refused"] = True
                e["reason"] = "lands on shared CDN infrastructure — not attributable"
            elif cat == "bulletproof":
                bulletproof_edges += 1
                e["hosting"] = f"bulletproof:{cls[1]}"
                e["note"] = "bulletproof / abuse-tolerant host — co-tenancy is a real signal"
            elif cat == "shared-hosting":
                e["hosting"] = f"shared-hosting:{cls[1]}"
                if node_verdict.get(e["dst"]) in ("malicious", "suspicious"):
                    promoted += 1
                    e["note"] = "shared host, but this co-tenant enriched malicious/suspicious — kept"
                else:
                    leads += 1
                    e["confidence"] = "low"
                    e["shared_host_candidate"] = True
                    e["note"] = "shared-hosting co-tenant — a lead, verify independently"
            kept_edges.append(e)
        cluster["edges"] = kept_edges

        if drop_refused and refused:
            referenced = {e["src"] for e in kept_edges} | {e["dst"] for e in kept_edges}
            cluster["nodes"] = [n for n in nodes
                                if n.get("role") == "seed"
                                or node_class.get(n["indicator"], ("", ""))[0] != "cdn"
                                or n["indicator"] in referenced]

        cluster["enrichment"] = {
            "station_available": bool(enrich_fn),
            "enriched": spent,
            "shared_infra_nodes": sum(1 for c in node_class.values() if c[0] == "cdn"),
            "edges_refused": refused,
            "shared_host_leads": leads,
            "shared_host_promoted": promoted,
            "bulletproof_edges": bulletproof_edges,
            "verdicts": verdict_counts,
        }
        return cluster

    return hook
