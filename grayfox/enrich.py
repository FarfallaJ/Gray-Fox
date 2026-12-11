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
# Scarce (low-quota) sources: only spent on the seed and the top-scoring nodes
# unless the caller asks for full enrichment. Station's STATION_SCARCE_SOURCES
# overrides this when Station is installed.
DEFAULT_SCARCE = ("virustotal", "greynoise", "shodan", "urlscan")
DEFAULT_SCARCE_TOP = 3


def _load_station() -> tuple[Callable | None, Callable | None, Callable | None]:
    """Return (station_enrich, cdn_from_text, hosting_from_text); any may be None.

    station_enrich(ind, sources=None, prior=None, ledger=None) -> Assessment.
    """
    enrich_fn = None
    cdn_fn = None
    hosting_fn = None
    try:
        from ioc_enrich.engine import enrich as _enrich  # type: ignore

        def enrich_fn(ind, sources=None, prior=None, ledger=None):
            kw = {}
            if prior:
                kw["prior"] = prior
            if ledger is not None:
                kw["ledger"] = ledger
            return _enrich(ind, sources=sources or _FAST_SOURCES, **kw)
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


def _scarce_set() -> set[str]:
    try:
        from ioc_enrich.quota import scarce_sources  # type: ignore
        return scarce_sources()
    except Exception:  # noqa: BLE001
        return set(DEFAULT_SCARCE)


def new_ledger():
    """A Station quota ledger (budgets from STATION_BUDGET_*), or None without Station."""
    try:
        from ioc_enrich.quota import new_ledger as _nl  # type: ignore
        return _nl()
    except Exception:  # noqa: BLE001
        return None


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


def _greynoise_from_assessment(d: dict) -> dict | None:
    """GreyNoise classification carried in a Station assessment, if it ran."""
    for src in d.get("sources") or []:
        if isinstance(src, dict) and src.get("source") == "greynoise" \
                and src.get("verdict") != "error":
            r = src.get("raw") or {}
            return {"noise": bool(r.get("noise")), "riot": bool(r.get("riot")),
                    "classification": r.get("classification"), "name": r.get("name")}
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
    tiered_fn: Callable | None = None,
    ledger: Any = None,
    full: bool = False,
    scarce_top: int = DEFAULT_SCARCE_TOP,
) -> Callable[[dict], dict]:
    """Build an enrich hook (cluster -> cluster) for grayfox.hunt(enrich=...).

    Tiered by default: every enriched node (up to ``budget``) gets the cheap
    sources (abuse.ch, OTX, AbuseIPDB, InternetDB, RDAP); the scarce ones
    (VirusTotal, GreyNoise, Shodan, urlscan) are added only for the seed and the
    ``scarce_top`` highest-risk nodes. ``full=True`` spends every source on every
    enriched node. ``ledger`` (a Station QuotaLedger) caps each source per run;
    a spent source is skipped and listed under ``enrichment.skipped_sources``.

    ``enrich_fn`` (legacy, one argument) keeps the old single-pass behaviour.
    """
    loaded_enrich, loaded_cdn, loaded_hosting = _load_station()
    legacy_fn = enrich_fn
    tiered = None if legacy_fn is not None else (tiered_fn or loaded_enrich)
    cdn_fn = cdn_fn or loaded_cdn or _fallback_cdn_from_text
    hosting_fn = hosting_fn or loaded_hosting  # may stay None

    def hook(cluster: dict) -> dict:
        nodes = cluster.get("nodes", [])
        edges = cluster.get("edges", [])
        spent = 0
        verdict_counts: dict[str, int] = {}
        node_class: dict[str, tuple[str, str]] = {}   # indicator -> (category, name)
        node_verdict: dict[str, str] = {}
        raw: dict[str, Any] = {}       # indicator -> assessment object / dict
        scarce_nodes: list[str] = []
        skipped: dict[str, int] = {}
        scarce = _scarce_set()
        cheap = [x for x in _FAST_SOURCES if x not in scarce]
        scarce_list = [x for x in _FAST_SOURCES if x in scarce]

        def _priority(n: dict) -> tuple:
            return (0 if n.get("role") == "seed" else 1,
                    0 if n.get("kind") == "ip" else 1)

        def _call(ind, sources=None, prior=None):
            if legacy_fn is not None:
                return legacy_fn(ind)
            return tiered(ind, sources=sources, prior=prior, ledger=ledger)

        # Pass 1: cheap tier (or everything, when full / legacy) on up to `budget` nodes.
        if legacy_fn is not None or tiered is not None:
            for node in sorted(nodes, key=_priority):
                if node.get("kind") not in ("ip", "domain") or spent >= budget:
                    continue
                try:
                    raw[node["indicator"]] = _call(
                        node["indicator"], None if full else cheap)
                    spent += 1
                except Exception:  # noqa: BLE001
                    pass

        # Pass 2: scarce tier for the seed + top-scoring nodes only.
        if tiered is not None and not full and scarce_list and raw:
            def _risk(ind):
                return int(_assess_to_dict(raw[ind]).get("risk_score") or 0)
            seeds = [n["indicator"] for n in nodes
                     if n.get("role") == "seed" and n["indicator"] in raw]
            others = sorted((n["indicator"] for n in nodes
                             if n.get("role") != "seed" and n["indicator"] in raw),
                            key=_risk, reverse=True)
            for ind in seeds + others[:max(0, scarce_top)]:
                prior = getattr(raw[ind], "sources", None)
                try:
                    raw[ind] = _call(ind, scarce_list, prior)
                    scarce_nodes.append(ind)
                except Exception:  # noqa: BLE001
                    pass

        for node in sorted(nodes, key=_priority):
            ind = node.get("indicator")
            cdn = cdn_fn(*(node.get("hostnames") or []), node.get("org") or "")
            d: dict = _assess_to_dict(raw.get(ind)) if ind in raw else {}
            if d.get("verdict"):
                node["verdict"] = d["verdict"]
                node_verdict[ind] = d["verdict"]
                verdict_counts[d["verdict"]] = verdict_counts.get(d["verdict"], 0) + 1
            if d.get("risk_score") is not None:
                node["risk_score"] = d["risk_score"]
            for src in d.get("skipped_sources") or []:
                skipped[src] = skipped.get(src, 0) + 1
            gn = _greynoise_from_assessment(d)
            if gn is not None:
                node["greynoise"] = gn
                if gn.get("noise") or gn.get("riot"):
                    node["noise"] = True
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
            "station_available": bool(legacy_fn or tiered),
            "enriched": spent,
            "tiers": ({"mode": "full" if full else "tiered",
                       "cheap": cheap, "scarce": scarce_list,
                       "scarce_nodes": scarce_nodes}
                      if tiered is not None else {"mode": "single-pass"}),
            "skipped_sources": [{"source": k, "nodes": v}
                                for k, v in sorted(skipped.items())],
            "shared_infra_nodes": sum(1 for c in node_class.values() if c[0] == "cdn"),
            "edges_refused": refused,
            "shared_host_leads": leads,
            "shared_host_promoted": promoted,
            "bulletproof_edges": bulletproof_edges,
            "verdicts": verdict_counts,
        }
        return cluster

    return hook
