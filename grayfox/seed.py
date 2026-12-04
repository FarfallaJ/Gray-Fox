"""Typed-seed parsing — a hunt can start from a host or straight from a signature.

A **host** seed (``domain:``, ``ip:``, ``url:``, or a bare host) gets fingerprinted
first. A **signature** seed (``favicon:<mmh3>``, ``jarm:<hash>``, ``cert:<...>``)
skips extraction and feeds a pivot directly — the common case when an advisory
publishes a hash or Pathfinder hands over a favicon it already pulled.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

SIGNATURE_KINDS = ("favicon", "jarm", "cert")


def parse(raw: str) -> dict:
    """Classify a raw seed into a typed descriptor with a stable ``indicator``."""
    raw = raw.strip()
    if "://" in raw:
        host = urlparse(raw).hostname
        return {"kind": "url", "value": raw, "host": host, "indicator": host or raw}

    if ":" in raw:
        prefix, _, rest = raw.partition(":")
        p, rest = prefix.strip().lower(), rest.strip()
        if p == "favicon":
            return {"kind": "favicon", "value": _as_int(rest), "host": None,
                    "indicator": f"favicon:{rest}"}
        if p == "jarm":
            return {"kind": "jarm", "value": rest, "host": None,
                    "indicator": f"jarm:{rest}"}
        if p == "cert":
            return {"kind": "cert", "value": rest, "host": None,
                    "indicator": f"cert:{rest}"}
        if p == "ip":
            return _bare_host(rest)
        if p == "domain":
            host = rest.split("/")[0]
            return {"kind": "domain", "value": host, "host": host, "indicator": host}
        if p == "url":
            target = rest if "://" in rest else f"http://{rest}"
            host = urlparse(target).hostname
            return {"kind": "url", "value": rest, "host": host, "indicator": host or rest}
        # Unknown prefix: fall through and treat the whole thing as host:port.

    return _bare_host(raw)


def is_signature(seed: dict) -> bool:
    return seed.get("kind") in SIGNATURE_KINDS


def _as_int(rest: str) -> int:
    try:
        return int(rest)
    except ValueError as exc:
        raise ValueError(
            f"favicon seed must be an integer mmh3 hash, got {rest!r}"
        ) from exc


def _bare_host(raw: str) -> dict:
    host = raw.split("/")[0].split(":")[0].strip()
    try:
        ipaddress.ip_address(host)
        return {"kind": "ip", "value": host, "host": host, "indicator": host}
    except ValueError:
        return {"kind": "domain", "value": host, "host": host, "indicator": host}
