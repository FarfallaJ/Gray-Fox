"""Turn a seed host into a SignatureBundle of pivotable fingerprints.

Two modes, one gate:

* **passive** (default) — read what Shodan already scanned for the host and lift the
  signatures from its record. Zero contact with the target.
* **active** — connect and compute the signatures directly. Gated three ways:

  1. ``confirm=False`` returns a preview of exactly what it would probe (and the
     verified egress) and touches nothing; only ``confirm=True`` fires.
  2. An :class:`~grayfox.egress.EgressGuard` must pass (VPN tunnel up, egress ASN
     not a home ASN) or the run is refused. No guard = refused (fail closed). The
     tunnel is re-checked before every probe and the full check is repeated after
     the run, so a VPN drop mid-run is caught and flagged.
  3. A :class:`~grayfox.active.RateLimiter` spaces runs out and caps them.

When a ``resolver`` is wired in (the MCP server does), the host is resolved
after the egress check and before anything else: a name that doesn't resolve
(NXDOMAIN / SERVFAIL / timeout / no A record) is reported as such, marked
``inconclusive``, sends no probe and does not spend a rate-limit slot. The
preview flags it too, so nobody confirms a probe against a dead name.

The active probes are injected as ``extractors`` so the orchestration is testable
offline; :func:`grayfox.active.default_extractors` supplies the real probes.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
from typing import Any, Callable

try:
    import mmh3
except ImportError:  # pragma: no cover - mmh3 is a declared dependency
    mmh3 = None

PROBES = ("HTTPS GET / and /favicon.ico as Chrome (curl_cffi), "
          "1 TLS handshake for the certificate")
JARM_PROBES = "JARM: 10 crafted TLS handshakes (recognisable by design)"
PROBE_ORDER = ("http", "favicon", "tls", "jarm")  # how a browser would go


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
    jarm: bool = False,
    guard: Any = None,
    limiter: Any = None,
    resolver: Callable[[str], dict] | None = None,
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
        return _preview(host, jarm, guard, resolver)

    return _active_fingerprint(host, extractors or {}, jarm, guard, limiter, resolver)


# -- Gate -----------------------------------------------------------------
def _probes(jarm: bool) -> str:
    return f"{PROBES}; {JARM_PROBES}" if jarm else PROBES


def _egress_status(guard: Any) -> dict[str, Any]:
    if guard is None:
        return {"ok": False, "reason": "no egress guard configured; refusing"}
    try:
        return guard.check()
    except Exception as exc:  # noqa: BLE001 - fail closed
        return {"ok": False, "reason": f"egress check failed: {type(exc).__name__}"}


def _resolve(host: str, resolver: Callable[[str], dict] | None) -> dict | None:
    """DNS pre-flight. Only ever called after the egress guard passed, so the
    lookup leaves through the tunnel like the probes would."""
    if resolver is None:
        return None
    try:
        return resolver(host) or {"rcode": "ERROR", "a": []}
    except Exception as exc:  # noqa: BLE001 - a resolver bug is a DNS failure, not a crash
        return {"rcode": "ERROR", "a": [], "note": type(exc).__name__}


def _dns_failure(res: dict | None) -> str | None:
    from .active import dns_failure
    return dns_failure(res)


def _preview(host: str, jarm: bool, guard: Any,
             resolver: Callable[[str], dict] | None = None) -> dict[str, Any]:
    eg = _egress_status(guard)
    out: dict[str, Any] = {"gate": "confirm_required", "host": host,
                           "probes": _probes(jarm), "egress": eg}
    if not eg["ok"]:
        # No DNS lookup either: off-tunnel it would leak interest in the host.
        ready = "An active run would be REFUSED: " + eg["reason"]
    else:
        res = _resolve(host, resolver)
        fail = _dns_failure(res)
        if res is not None:
            out["dns"] = res
        if fail:
            out["gate"] = "dns_unresolved"
            out["inconclusive"] = True
            out["reason"] = fail
            out["message"] = (f"{host} does not resolve ({fail}). Nothing to probe: "
                              "an active run would send nothing and is not offered. "
                              "Result is INCONCLUSIVE about the host, not clean.")
            return out
        ready = "Re-run with confirm=True to proceed."
    out["message"] = (f"Active fingerprint will connect to {host} and run: "
                      f"{_probes(jarm)}. {ready}")
    return out


def _refused(host: str, gate: str, reason: str, **extra: Any) -> dict[str, Any]:
    return {"gate": gate, "host": host, "refused": True, "reason": reason,
            "probes_sent": [], **extra}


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
def _active_fingerprint(host: str, extractors: dict[str, Callable], jarm: bool,
                        guard: Any, limiter: Any,
                        resolver: Callable[[str], dict] | None = None) -> dict[str, Any]:
    # 1. Egress first: nothing is sent, and no rate-limit slot is spent, unless
    #    traffic is provably leaving through the tunnel.
    eg = _egress_status(guard)
    if not eg["ok"]:
        return _refused(host, "egress_refused", eg["reason"], egress=eg)

    # 1b. DNS pre-flight: a dead name is a finding (NXDOMAIN etc.), not an empty
    #     result, and it doesn't cost one of the session's active runs.
    res = _resolve(host, resolver)
    fail = _dns_failure(res)
    if fail:
        return {"gate": "dns_unresolved", "host": host, "inconclusive": True,
                "status": "inconclusive", "reason": fail, "dns": res,
                "probes_sent": [], "egress": eg}

    # 2. Rate limit.
    slot = limiter.acquire() if limiter is not None else {"ok": True, "waited": 0}
    if not slot["ok"]:
        return _refused(host, "rate_limited", slot["reason"], egress=eg)

    bundle = _empty_bundle(host)
    bundle["source"] = "active"
    bundle["egress"] = {k: eg.get(k) for k in ("ip", "asn", "org", "tunnel")}
    bundle["probes_sent"] = []
    bundle["probe_errors"] = {}
    bundle["rate_limit"] = {"waited_s": slot.get("waited", 0)}
    if res is not None:
        bundle["dns"] = res
        if res.get("rcode") != "IP":
            bundle["ips"] = list(res.get("a") or [])

    plan = [n for n in PROBE_ORDER
            if n in extractors and (n != "jarm" or jarm)]
    for i, name in enumerate(plan):
        # 3. Re-check the tunnel (local, no network) before every probe.
        try:
            tun = guard.tunnel()
        except Exception as exc:  # noqa: BLE001 - incl. a guard with no tunnel(): fail closed
            tun = {"ok": False, "reason": f"tunnel check failed: {type(exc).__name__}"}
        if not tun.get("ok"):
            bundle["aborted"] = f"tunnel dropped before {name} probe: {tun.get('reason')}"
            break
        if i and limiter is not None and hasattr(limiter, "pause"):
            limiter.pause()
        bundle["probes_sent"].append(name)
        try:
            value = extractors[name](host)
        except Exception as exc:  # noqa: BLE001 - one probe never aborts the run
            from .active import ProbeFailed, _clip
            bundle["probe_errors"][name] = (_clip(exc) if isinstance(exc, ProbeFailed)
                                            else type(exc).__name__)
            continue
        if name == "favicon":
            if value:
                bundle["favicon"] = favicon_hash(value)
        elif name == "jarm":
            bundle["jarm"] = value
        else:
            bundle[name] = value or {}

    # 3b. Did anything come back? An all-empty bundle must say so, with why,
    #     rather than look like a clean host.
    got = [n for n in ("http", "tls", "favicon", "jarm") if bundle.get(n)]
    bundle["status"] = "ok" if got else "inconclusive"
    if not got:
        why = "; ".join(f"{k}: {v}" for k, v in bundle["probe_errors"].items())
        bundle["inconclusive"] = True
        bundle["reason"] = ("no probe returned data" + (f" ({why})" if why else "")
                            + (f"; {bundle['aborted']}" if bundle.get("aborted") else "")
                            + ". Inconclusive about the host, not clean.")

    # 4. Re-verify egress after the run: a VPN that dropped (or a server switch)
    #    mid-run means the probes may not have left from the checked exit.
    after = _egress_status(guard)
    if not after["ok"] or after.get("asn") != eg.get("asn") or after.get("ip") != eg.get("ip"):
        bundle["egress_warning"] = (
            "egress changed or failed during the run; treat the vantage point "
            "as uncertain" + (f" ({after.get('reason')})" if not after["ok"] else ""))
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


# -- Back-compat: real probes now live in grayfox.active ---------------------
def default_extractors(timeout: int = 15, jarm: bool = False):  # pragma: no cover - network
    from .active import default_extractors as _real
    return _real(timeout=timeout, jarm=jarm)
