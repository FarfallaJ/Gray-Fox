"""Certificate pivot via crt.sh, with a Certspotter fallback (both keyless).

Given a domain — or a cert SHA-256 / serial — certificate-transparency search
returns every cert mentioning it, and the SANs on those certs name the operator's
sibling domains outright. A shared cert is specific, so these are high-confidence
hits. crt.sh is chronically slow/flaky, so on failure we fall back to Certspotter
and, if both fail, return nothing rather than raising (one dead source must not
abort the hunt).
"""
from __future__ import annotations

from typing import Any, Callable

CRTSH = "https://crt.sh/"
CERTSPOTTER = "https://api.certspotter.com/v1/issuances"


def _default_http(url: str, params: dict[str, Any]) -> Any:
    import requests

    r = requests.get(url, params=params, timeout=30, headers={"User-Agent": "grayfox"})
    r.raise_for_status()
    return r.json()


def _names_from_entry(entry: dict) -> set[str]:
    names: set[str] = set()
    for n in (entry.get("name_value") or "").split("\n"):
        n = n.strip().lower().lstrip("*.")
        if n:
            names.add(n)
    cn = (entry.get("common_name") or "").strip().lower().lstrip("*.")
    if cn:
        names.add(cn)
    return names


def _certspotter(domain: str, http: Callable[[str, dict], Any] | None) -> set[str]:
    """Fallback CT source when crt.sh is unavailable. Never raises."""
    names: set[str] = set()
    try:
        get = http or _default_http
        data = get(CERTSPOTTER, {"domain": domain, "include_subdomains": "true",
                                 "expand": "dns_names"}) or []
        for item in data:
            for n in item.get("dns_names", []) or []:
                n = n.strip().lower().lstrip("*.")
                if n:
                    names.add(n)
    except Exception:  # noqa: BLE001
        pass
    return names


def cert_pivot(
    query: str,
    http: Callable[[str, dict], Any] | None = None,
    limit: int = 1000,
    exclude: str | None = None,
    cs_http: Callable[[str, dict], Any] | None = None,
) -> list[dict]:
    http = http or _default_http
    names: set[str] = set()
    try:
        entries = http(CRTSH, {"q": query, "output": "json"}) or []
        for e in entries:
            names |= _names_from_entry(e)
    except Exception:  # noqa: BLE001 — crt.sh flaky; try Certspotter instead
        names |= _certspotter(query, cs_http)
    names.discard((exclude or "").lower().lstrip("*."))
    return [
        {"indicator": name, "kind": "domain", "pivot": "cert",
         "confidence": "high", "source": "crtsh"}
        for name in sorted(names)[:limit]
    ]
