"""JARM pivot: find servers running the same TLS stack.

Many C2 frameworks ship a default JARM fingerprint, so a shared JARM clusters hosts
by the software behind them — a strong starting pivot alongside the favicon.
"""
from __future__ import annotations

from typing import Any

from .common import hits_from_matches, paged_search


def jarm_pivot(shodan: Any, jarm: str, max_results: int = 100) -> list[dict]:
    matches = paged_search(
        lambda page: shodan.jarm_search(jarm, page=page),
        max_results=max_results,
    )
    return hits_from_matches(matches, pivot="jarm", confidence="high")
