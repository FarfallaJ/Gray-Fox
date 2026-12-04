"""Turn a seed host into a SignatureBundle of pivotable fingerprints.

Two modes, one gate:

* **passive** (default) — read what Shodan already scanned for the host and lift the
  signatures from its record. Zero contact with the target.
* **active** — connect and compute the signatures directly. Gated: an active call
  with ``confirm=False`` returns a preview of exactly what it would probe and
  touches nothing; only ``confirm=True`` fires.

The active probes are injected as ``extractors`` so the orchestration is testable
offline; ``default_extractors()`` supplies real network probes for the favicon and
HTTP fingerprint (TLS/JARM extractors arrive with the pivot PRs).
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
from typing import Any, Callable

try:
    import mmh3
except ImportError:  # pragma: no cover - mmh3 is a declared dependency
    mmh3 = None

PROBES = "TLS handshake (JARM), HTTPS GET (favicon, title, headers)"


# -- Seed parsing ---------------------------------------------------------
# Host vs. typed-signature classification lives in grayfox.seed; re-exported here
# so callers can still do fingerprint(parse_seed(raw)).
from .seed import parse as parse_seed


# -- Favicon --------------------------------------------------------------
def favicon_hash(favicon_bytes: bytes) -> dict[str, Any]:
    """Shodan-convention favicon hash: mmh3 over the *base64-encoded* bytes (with the
    line breaks ``base64.encodebytes`` inserts), plus a plain sha256."""
    if mmh3 is None:  # pragma: no cover
        raise RuntimeError("mmh3 is required for favicon hashing (pip install mmh3)")
    b64 = base64.encodebytes(favicon_bytes)
    return {
        "mmh3": mmh3.hash(b64),
        "sha256": hashlib.sha256(favicon_bytes).hexdigest(),
    }


# -- Public entry point ---------------------------------------------------
def fingerprint(
    seed: str | dict,
    active: bool = False,
    confirm: bool = False,
    shodan: Any = None,
    extractors: dict[str, Callable] | None = None,
    egress: str | None = None,
) -> dict[str, Any]:
    """Return a SignatureBundle for a host (or, for a gated active call awaiting
    confirmation, a preview describing what it would probe)."""
    parsed = parse_seed(seed) if isinstance(seed, str) else seed
    host = parsed.get("host")
    if not host:
        raise ValueError(f"could not parse a host from seed: {seed!r}")

    if not active:
        return _passive_fingerprint(host, shodan)

    if not confirm:
        return _preview(host, egress)

    return _active_fingerprint(host, extractors or {})


# -- Gate -----------------------------------------------------------------
def _preview(host: str, egress: str | None) -> dict[str, Any]:
    return {
        "gate": "confirm_required",
        "host": host,
        "probes": PROBES,
        "egress": egress or "direct",
        "message": (
            f"Active fingerprint will connect to {host} and run: {PROBES}. "
            f"Re-run with confirm=True to proceed."
        ),
    }


# -- Passive --------------------------------------------------------------
def _passive_fingerprint(host: str, shodan: Any) -> dict[str, Any]:
    if shodan is None:
        raise ValueError("passive fingerprint needs a Shodan client (shodan=...)")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        raise NotImplementedError(
            "passive fingerprint of a domain needs resolution to an IP first "
            "(arrives with the passive-DNS pivot); pass an IP for now"
        )
    return _bundle_from_shodan(host, shodan.host(host))


def _bundle_from_shodan(host: str, rec: dict[str, Any]) -> dict[str, Any]:
    bundle = _empty_bundle(host)
    bundle["source"] = "passive:shodan"
    ip = rec.get("ip_str")
    if ip:
        bundle["ips"] = [ip]
    bundle["asn"] = {"asn": rec.get("asn"), "org": rec.get("org")}

    for svc in rec.get("data", []):
        ssl = svc.get("ssl") or {}
        if ssl and not bundle["tls"]:
            cert = ssl.get("cert") or {}
            serial = cert.get("serial")
            bundle["tls"] = {
                "sha256": (cert.get("fingerprint") or {}).get("sha256"),
                "serial": str(serial) if serial is not None else None,
                "issuer": (cert.get("issuer") or {}).get("CN"),
                "subject": (cert.get("subject") or {}).get("CN"),
            }
            if ssl.get("jarm") and not bundle["jarm"]:
                bundle["jarm"] = ssl["jarm"]

        http = svc.get("http") or {}
        if http and not bundle["http"]:
            html = http.get("html") or ""
            bundle["http"] = {
                "server": svc.get("product"),
                "title": http.get("title"),
                "body_sha256": hashlib.sha256(html.encode("utf-8", "ignore")).hexdigest()
                if html
                else None,
            }
            fav = http.get("favicon") or {}
            if fav.get("hash") is not None and not bundle["favicon"]:
                bundle["favicon"] = {"mmh3": fav["hash"], "sha256": None}
    return bundle


# -- Active ---------------------------------------------------------------
def _active_fingerprint(host: str, extractors: dict[str, Callable]) -> dict[str, Any]:
    bundle = _empty_bundle(host)
    bundle["source"] = "active"

    fav = extractors.get("favicon")
    if fav:
        data = fav(host)
        if data:
            bundle["favicon"] = favicon_hash(data)

    http_fn = extractors.get("http")
    if http_fn:
        bundle["http"] = http_fn(host) or {}

    tls_fn = extractors.get("tls")
    if tls_fn:
        bundle["tls"] = tls_fn(host) or {}

    jarm_fn = extractors.get("jarm")
    if jarm_fn:
        bundle["jarm"] = jarm_fn(host)

    return bundle


def _empty_bundle(host: str) -> dict[str, Any]:
    return {
        "host": host,
        "ips": [],
        "asn": {},
        "tls": {},
        "jarm": None,
        "favicon": {},
        "http": {},
        "source": None,
    }


# -- Default real probes (used in production; tests inject fakes) ----------
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _extract_title(html: str) -> str | None:
    m = _TITLE_RE.search(html or "")
    return m.group(1).strip() if m else None


def default_extractors(timeout: int = 15) -> dict[str, Callable]:  # pragma: no cover - network
    """Real active probes for the favicon and HTTP fingerprint. Only reached on a
    confirmed active run; TLS/JARM extractors arrive with the pivot PRs."""
    import requests

    def favicon(host: str) -> bytes | None:
        for scheme in ("https", "http"):
            try:
                r = requests.get(f"{scheme}://{host}/favicon.ico", timeout=timeout)
                if r.ok and r.content:
                    return r.content
            except requests.RequestException:
                continue
        return None

    def http(host: str) -> dict[str, Any]:
        for scheme in ("https", "http"):
            try:
                r = requests.get(f"{scheme}://{host}/", timeout=timeout)
                return {
                    "server": r.headers.get("Server"),
                    "title": _extract_title(r.text),
                    "body_sha256": hashlib.sha256(r.content).hexdigest(),
                }
            except requests.RequestException:
                continue
        return {}

    return {"favicon": favicon, "http": http}
