"""Nameserver pivot: cluster domains that delegate to the same *rare* nameservers.

Operators often point a batch of domains at one set of nameservers — a self-hosted
NS pair, or a niche/bulletproof DNS provider. Finding the other domains delegated to
those nameservers surfaces the rest of the cluster.

The whole technique lives or dies on a popularity filter: a shared public provider
(Cloudflare, Route 53, GoDaddy, …) hosts millions of unrelated domains, so pivoting
on it is pure noise. Those are denylisted here; only rare nameservers are pivoted,
at ``low`` confidence and flagged ``shared_host_candidate`` — a co-tenant is a lead,
not a confirmed link, until enrichment weighs it. (A shared *hosting* provider's
co-tenants can still be real cluster members on bulletproof infrastructure, so they
are kept and labeled, never blindly refused the way a CDN edge is.)

Forward resolution (domain -> NS) is a free DNS lookup. The reverse (NS -> domains)
needs a dataset; the default uses Mnemonic's passive DNS (keyless). Both the resolver
and the reverse lookup are injectable for offline testing.
"""
from __future__ import annotations

from typing import Callable
from urllib.parse import quote

# Big shared DNS providers — their nameservers front millions of unrelated domains.
SHARED_PROVIDER_TOKENS = (
    "cloudflare", "awsdns", "amazonaws", "azure-dns", "googledomains", "google.com",
    "domaincontrol",        # GoDaddy
    "registrar-servers",    # Namecheap
    "dnsmadeeasy", "akam", "akamai", "ultradns", "dynect", "nsone", "constellix",
    "name.com", "gandi", "ovh", "hetzner", "digitalocean", "linode", "vultr",
    "hover", "wixdns", "squarespacedns", "shopify", "bluehost", "hostgator",
    "sedoparking", "parkingcrew", "above.com", "he.net", "cloudns", "dns.com",
    "worldnic", "networksolutions", "register.com", "ionos", "1and1",
)


def is_shared_provider(ns: str) -> bool:
    low = ns.lower()
    return any(tok in low for tok in SHARED_PROVIDER_TOKENS)


def _json_get(url: str, headers: dict | None = None):
    import requests

    r = requests.get(url, headers=headers or {}, timeout=30)
    r.raise_for_status()
    return r.json()


def _default_resolver(domain: str) -> list[str]:
    try:
        import dns.resolver

        ans = dns.resolver.resolve(domain, "NS")
        return sorted(str(r.target).rstrip(".").lower() for r in ans)
    except Exception:
        return []


def resolve_ns(domain: str, resolver: Callable | None = None) -> list[str]:
    return (resolver or _default_resolver)(domain)


def mnemonic_reverse(http: Callable | None = None) -> Callable[[str], list[str]]:
    """Build a reverse-NS lookup over Mnemonic passive DNS: given a nameserver, find
    the domains whose NS records point at it (keyless)."""
    get = http or _json_get

    def _reverse(ns: str) -> list[str]:
        try:
            data = get(f"https://api.mnemonic.no/pdns/v3/{quote(ns, safe='')}")
        except Exception:
            return []
        doms = set()
        for rec in (data.get("data") or []):
            if (rec.get("rrtype") or "").lower() == "ns" \
                    and (rec.get("answer") or "").rstrip(".").lower() == ns.lower():
                q = (rec.get("query") or "").rstrip(".").lower()
                if q:
                    doms.add(q)
        return sorted(doms)

    return _reverse


def ns_pivot(
    domain: str,
    *,
    resolver: Callable | None = None,
    reverse: Callable | None = None,
    include_shared: bool = False,
    limit: int = 1000,
) -> list[dict]:
    """domain -> its rare nameservers -> other domains delegated to them."""
    seed_low = domain.rstrip(".").lower()
    hits: list[dict] = []
    seen: set[str] = set()
    for ns in resolve_ns(domain, resolver=resolver):
        if not include_shared and is_shared_provider(ns):
            continue
        if reverse is None:
            continue
        for dom in reverse(ns):
            dom = (dom or "").rstrip(".").lower()
            if not dom or dom == seed_low or dom in seen:
                continue
            seen.add(dom)
            hits.append({"indicator": dom, "kind": "domain", "pivot": "ns",
                         "confidence": "low", "source": "ns", "nameserver": ns,
                         "shared_host_candidate": True})
            if len(hits) >= limit:
                return hits
    return hits
