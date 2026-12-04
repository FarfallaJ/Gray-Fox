"""Shared pivot helpers: normalize Shodan search matches into hits, and page a
search while respecting the per-hunt credit cap."""
from __future__ import annotations

from typing import Any, Callable

from ..shodan_client import CreditCapExceeded


def hit_from_match(match: dict, pivot: str, confidence: str = "high") -> dict | None:
    ip = match.get("ip_str")
    if not ip:
        return None
    return {
        "indicator": ip,
        "kind": "ip",
        "pivot": pivot,
        "confidence": confidence,
        "hostnames": list(match.get("hostnames") or []),
        "port": match.get("port"),
        "source": "shodan",
    }


def hits_from_matches(matches: list[dict], pivot: str, confidence: str = "high") -> list[dict]:
    out = []
    for m in matches:
        h = hit_from_match(m, pivot, confidence)
        if h:
            out.append(h)
    return out


def paged_search(
    search_fn: Callable[[int], dict[str, Any]],
    max_results: int = 100,
    page_size: int = 100,
) -> list[dict]:
    """Collect matches across pages up to ``max_results``. Stops on an empty or
    short page, and bows out cleanly if the Shodan credit cap is hit mid-pivot."""
    collected: list[dict] = []
    page = 1
    while len(collected) < max_results:
        try:
            result = search_fn(page)
        except CreditCapExceeded:
            break
        matches = result.get("matches") or []
        if not matches:
            break
        collected.extend(matches)
        if len(matches) < page_size:
            break
        page += 1
    return collected[:max_results]
