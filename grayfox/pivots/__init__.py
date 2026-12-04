"""Pivots: turn a signature into the other hosts that carry it.

PR 2 ships the two strong starting pivots — favicon hash and JARM. Cert and
passive-DNS pivots arrive next.
"""
from __future__ import annotations

from typing import Any

from .cert import cert_pivot
from .favicon import favicon_pivot
from .jarm import jarm_pivot
from .ns import ns_pivot
from .pdns import passive_dns_pivot

__all__ = [
    "favicon_pivot",
    "jarm_pivot",
    "cert_pivot",
    "passive_dns_pivot",
    "ns_pivot",
    "run_pivots",
    "signatures_from_seed",
    "signatures_from_bundle",
]


def signatures_from_seed(seed: dict) -> dict:
    """Pull the directly-pivotable signature out of a typed signature seed."""
    if seed.get("kind") == "favicon":
        return {"favicon": seed["value"]}
    if seed.get("kind") == "jarm":
        return {"jarm": seed["value"]}
    return {}


def signatures_from_bundle(bundle: dict) -> dict:
    """Pull the pivotable signatures out of a fingerprint SignatureBundle."""
    return {
        "favicon": (bundle.get("favicon") or {}).get("mmh3"),
        "jarm": bundle.get("jarm"),
    }


def run_pivots(shodan: Any, signatures: dict, max_results: int = 100) -> list[dict]:
    """Run every applicable strong pivot and return the combined hits."""
    hits: list[dict] = []
    if signatures.get("favicon") is not None:
        hits += favicon_pivot(shodan, signatures["favicon"], max_results=max_results)
    if signatures.get("jarm"):
        hits += jarm_pivot(shodan, signatures["jarm"], max_results=max_results)
    return hits
