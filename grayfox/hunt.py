"""Compose the hunt: seed -> pivots -> corroborate -> cluster (-> enrich).

A signature seed (``favicon:``/``jarm:``/``cert:``) feeds its pivot directly. A host
seed is fingerprinted first (passively, via Shodan) to get its favicon/JARM, and also
pivots on its cert (crt.sh), passive DNS (VT / OTX / Mnemonic / Validin / HackerTarget),
and nameservers. Weak passive-DNS and NS hits are corroborated/weighted before they
join. ``enrich`` is an injectable hook (GreyNoise pruning, or the Station verdict bridge).
``ledger`` (a Station QuotaLedger) gates the VirusTotal / OTX passive-DNS lookups.
"""
from __future__ import annotations

from typing import Any, Callable

from . import cluster
from . import seed as seed_mod
from .fingerprint import fingerprint
from .pivots import (
    cert_pivot,
    ns_pivot,
    passive_dns_pivot,
    run_pivots,
    signatures_from_bundle,
    signatures_from_seed,
)


def hunt(
    raw_seed: str,
    *,
    shodan: Any = None,
    crt_http: Callable | None = None,
    dns_http: Callable | None = None,
    dns_text_http: Callable | None = None,
    vt_key: str | None = None,
    otx_key: str | None = None,
    validin_key: str | None = None,
    ht_key: str | None = None,
    ns_resolver: Callable | None = None,
    ns_reverse: Callable | None = None,
    node_cap: int = 200,
    max_results: int = 100,
    corroborate_min: int = 2,
    enrich: Callable[[dict], dict] | None = None,
    ledger: Any = None,
) -> dict:
    seed = seed_mod.parse(raw_seed)
    kind = seed.get("kind")
    host = seed.get("host")
    hits: list[dict] = []
    skipped: list[dict] = []

    def _safe(label, fn, *a, **k):
        # One flaky source (crt.sh timeout, a passive-DNS 5xx) must never abort
        # the whole hunt. Record it and move on.
        try:
            return fn(*a, **k) or []
        except Exception as e:  # noqa: BLE001
            skipped.append({"pivot": label, "error": f"{type(e).__name__}: {e}"})
            return []

    if kind in ("favicon", "jarm"):
        if shodan:
            hits += _safe(kind, run_pivots, shodan,
                          signatures_from_seed(seed), max_results=max_results)
    elif kind == "cert":
        hits += _safe("cert", cert_pivot, seed["value"], http=crt_http, limit=max_results)
    elif host:
        if kind == "ip" and shodan:
            def _ip_sig():
                bundle = fingerprint(host, shodan=shodan)
                return run_pivots(shodan, signatures_from_bundle(bundle),
                                  max_results=max_results)
            hits += _safe("favicon/jarm", _ip_sig)
        if kind in ("domain", "url"):
            hits += _safe("cert", cert_pivot, host, http=crt_http,
                          limit=max_results, exclude=host)
            if ns_reverse is not None:
                hits += _safe("ns", ns_pivot, host, resolver=ns_resolver,
                              reverse=ns_reverse, limit=max_results)
        pdns_kind = "ip" if kind == "ip" else "domain"
        if ledger is not None:  # passive-DNS lookups draw on the run's VT / OTX budgets
            if vt_key and not ledger.allow("virustotal"):
                vt_key = None
            if otx_key and not ledger.allow("otx"):
                otx_key = None
        hits += _safe("pdns", passive_dns_pivot, host, pdns_kind,
                      vt_key=vt_key, otx_key=otx_key, validin_key=validin_key, ht_key=ht_key,
                      http=dns_http, text_http=dns_text_http)

    hits = cluster.corroborate(hits, min_sources=corroborate_min)
    result = cluster.build(seed, hits, node_cap=node_cap)
    if skipped:
        result["skipped_pivots"] = skipped
    if enrich:
        result = enrich(result)
    return result
