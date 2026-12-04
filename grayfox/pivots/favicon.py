"""Favicon-hash pivot: find every indexed host serving the same favicon.

The strongest cheap pivot — a reused phishing kit or panel login carries the same
favicon across all of an operator's hosts, and a matching mmh3 is rarely coincidence.
"""
from __future__ import annotations

from typing import Any

from .common import hits_from_matches, paged_search


def favicon_pivot(shodan: Any, mmh3_hash: int, max_results: int = 100) -> list[dict]:
    matches = paged_search(
        lambda page: shodan.favicon_search(mmh3_hash, page=page),
        max_results=max_results,
    )
    return hits_from_matches(matches, pivot="favicon", confidence="high")
