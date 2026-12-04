"""Certificate pivot via crt.sh (keyless).

Given a domain — or a cert SHA-256 / serial — crt.sh's certificate-transparency
search returns every cert mentioning it, and the SANs on those certs name the
operator's sibling domains outright. A shared cert is specific, so these are
high-confidence hits.
"""
from __future__ import annotations

from typing import Any, Callable

CRTSH = "https://crt.sh/"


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


def cert_pivot(
    query: str,
    http: Callable[[str, dict], Any] | None = None,
    limit: int = 1000,
    exclude: str | None = None,
) -> list[dict]:
    http = http or _default_http
    entries = http(CRTSH, {"q": query, "output": "json"}) or []
    names: set[str] = set()
    for e in entries:
        names |= _names_from_entry(e)
    names.discard((exclude or "").lower().lstrip("*."))
    return [
        {"indicator": name, "kind": "domain", "pivot": "cert",
         "confidence": "high", "source": "crtsh"}
        for name in sorted(names)[:limit]
    ]
