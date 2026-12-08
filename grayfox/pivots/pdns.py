"""Passive-DNS pivot across multiple free / owned sources.

For a **domain** seed, passive DNS gives the IPs it resolved to; for an **IP** seed,
the domains that pointed at it. Each source is weak on its own, so every hit is
tagged ``low`` confidence and carries its ``source`` for the cross-source
corroboration step (``cluster.corroborate``) — the more independent sources agree,
the more a node is worth keeping.

Sources, all free or already-owned:
  - VirusTotal  (keyed, owned)      JSON
  - OTX         (keyless; sends X-OTX-API-KEY when a key is set) JSON
  - Mnemonic    (free, keyless)     JSON
  - Validin     (free community key) JSON   -- endpoint/schema flagged below
  - HackerTarget(free, keyless)     plain text

JSON sources use ``http(url, headers)``; HackerTarget uses ``text_http(url)``. Both
are injectable for offline testing. A single source failing never kills the pivot.
"""
from __future__ import annotations

from typing import Any, Callable
from urllib.parse import quote

VT_BASE = "https://www.virustotal.com/api/v3"
OTX_BASE = "https://otx.alienvault.com/api/v1"
MNEMONIC_BASE = "https://api.mnemonic.no/pdns/v3"
VALIDIN_BASE = "https://app.validin.com/api"
HT_BASE = "https://api.hackertarget.com"


def _json_get(url: str, headers: dict | None = None) -> Any:
    import requests

    r = requests.get(url, headers=headers or {}, timeout=30)
    r.raise_for_status()
    return r.json()


def _text_get(url: str) -> str:
    import requests

    r = requests.get(url, timeout=30)
    r.raise_for_status()
    return r.text


# -- per-source extractors: each returns a list of {"ip", "hostname"} pairs --------
def _vt(indicator, kind, vt_key, get):
    path = "domains" if kind == "domain" else "ip_addresses"
    data = get(f"{VT_BASE}/{path}/{quote(indicator, safe='')}/resolutions", {"x-apikey": vt_key})
    return [
        {"ip": (d.get("attributes") or {}).get("ip_address"),
         "hostname": (d.get("attributes") or {}).get("host_name")}
        for d in (data.get("data") or [])
    ]


def _otx(indicator, kind, otx_key, get):
    # OTX answers passive-DNS queries without a key, but authenticated calls get
    # higher rate limits, so send the key when one is configured.
    itype = "domain" if kind == "domain" else "IPv4"
    headers = {"X-OTX-API-KEY": otx_key} if otx_key else None
    data = get(f"{OTX_BASE}/indicators/{itype}/{quote(indicator, safe='')}/passive_dns",
               headers)
    return [
        {"ip": d.get("address"), "hostname": d.get("hostname")}
        for d in (data.get("passive_dns") or [])
    ]


def _mnemonic(indicator, kind, get):
    data = get(f"{MNEMONIC_BASE}/{quote(indicator, safe='')}", None)
    pairs = []
    for rec in (data.get("data") or []):
        rr = (rec.get("rrtype") or "").lower()
        if rr in ("a", "aaaa"):
            pairs.append({"ip": rec.get("answer"), "hostname": rec.get("query")})
        elif rr == "cname":
            pairs.append({"ip": None, "hostname": rec.get("answer")})
    return pairs


def _validin(indicator, kind, validin_key, get):
    # NOTE: endpoint + response schema are a best-effort placeholder. Confirm against
    # https://docs.validin.com once an API key is in hand, then adjust the path and
    # the field mapping below. Gated behind the key, so it is inert until then.
    path = "domain" if kind == "domain" else "ip"
    data = get(
        f"{VALIDIN_BASE}/axon/{path}/dns/history/{quote(indicator, safe='')}",
        {"Authorization": f"Bearer {validin_key}"},
    )
    pairs = []
    for rec in (data.get("records") or data.get("data") or []):
        rtype = (rec.get("type") or "").upper()
        ip = rec.get("value") if rtype in ("A", "AAAA") else rec.get("ip")
        host = rec.get("key") or rec.get("host") or rec.get("domain")
        pairs.append({"ip": ip, "hostname": host})
    return pairs


def _hackertarget(indicator, kind, ht_key, tget):
    suffix = f"&apikey={quote(ht_key, safe='')}" if ht_key else ""
    q = quote(indicator, safe="")
    pairs = []
    if kind == "ip":
        text = tget(f"{HT_BASE}/reverseiplookup/?q={q}{suffix}")
        for line in text.splitlines():
            line = line.strip()
            if not line or "," in line or "api count exceeded" in line.lower() \
                    or line.lower().startswith("error"):
                continue
            pairs.append({"ip": indicator, "hostname": line})
    else:
        text = tget(f"{HT_BASE}/hostsearch/?q={q}{suffix}")
        for line in text.splitlines():
            line = line.strip()
            if "," not in line or "api count exceeded" in line.lower():
                continue
            host, _, ip = line.partition(",")
            pairs.append({"ip": ip.strip(), "hostname": host.strip()})
    return pairs


def _resolution_hits(pairs, seed_kind, source):
    hits = []
    for p in pairs:
        if seed_kind == "domain":
            ind, kind = p.get("ip"), "ip"
        else:  # ip seed -> discover domains
            ind, kind = p.get("hostname"), "domain"
        if not ind:
            continue
        hits.append({"indicator": ind, "kind": kind, "pivot": "pdns",
                     "confidence": "low", "source": source})
    return hits


def passive_dns_pivot(
    indicator: str,
    kind: str,
    *,
    vt_key: str | None = None,
    otx_key: str | None = None,
    validin_key: str | None = None,
    ht_key: str | None = None,
    http: Callable | None = None,
    text_http: Callable | None = None,
) -> list[dict]:
    """Run every available passive-DNS source and return source-tagged weak hits."""
    get = http or _json_get
    tget = text_http or _text_get

    sources: list[tuple[str, Callable]] = [
        ("vt", (lambda: _vt(indicator, kind, vt_key, get)) if vt_key else list),
        ("otx", lambda: _otx(indicator, kind, otx_key, get)),
        ("mnemonic", lambda: _mnemonic(indicator, kind, get)),
        ("validin", (lambda: _validin(indicator, kind, validin_key, get)) if validin_key else list),
        ("hackertarget", lambda: _hackertarget(indicator, kind, ht_key, tget)),
    ]

    hits: list[dict] = []
    for source, fn in sources:
        try:
            hits += _resolution_hits(fn(), kind, source)
        except Exception:
            pass
    return hits
