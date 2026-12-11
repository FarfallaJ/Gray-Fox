"""Real active probes, built to look like one ordinary browser visit.

Only reached on a confirmed active run that has passed the egress guard.

OPSEC budget per host (default):
  * 1x HTTPS GET ``/``            — Chrome TLS + HTTP/2 + headers (curl_cffi impersonation)
  * 1x HTTPS GET ``/favicon.ico`` — same scheme, same impersonation
  * 1x TLS handshake for the cert — Python ``ssl`` (the one non-browser ClientHello)
  * JARM only when asked (``jarm=True``): 10 deliberately odd ClientHellos. JARM is
    *not* disguisable and is well known to defenders; prefer Shodan's passive JARM.

All probes: IPv4 only (matches the egress check), no redirects followed (a
redirect is recorded, never chased to a third party), TLS verification off
(C2 often runs self-signed certs), no retries. Plain HTTP is tried only if the
HTTPS request fails outright.
"""
from __future__ import annotations

import hashlib
import ipaddress
import random
import re
import socket
import ssl
import threading
import time
from typing import Any, Callable

IMPERSONATE = "chrome"
JARM_FAILED = "0" * 62
MAX_BODY = 2 * 1024 * 1024      # hostile servers can stream forever; stop reading
MAX_FAVICON = 512 * 1024
MAX_TEXT = 200                  # attacker-controlled strings that reach the chat

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _extract_title(html: str) -> str | None:
    m = _TITLE_RE.search(html or "")
    return _clip(m.group(1).strip()) if m else None


def _clip(value: Any) -> str | None:
    """Attacker-controlled text (title, Server, Location) is returned into an
    LLM's context: keep it short and printable so it can't carry much."""
    if value is None:
        return None
    text = "".join(ch for ch in str(value) if ch.isprintable())
    return text[:MAX_TEXT]


# -- Dependency preflight ------------------------------------------------------
def missing_deps(jarm: bool = False) -> list[str]:
    """Packages an active run needs. Missing ones refuse the run (fail closed)
    rather than falling back to a scripted, easily-flagged TLS fingerprint."""
    need = {"curl_cffi": "curl_cffi", "psutil": "psutil"}
    if jarm:
        need["jarm"] = "pyjarm"
    missing = []
    for mod, pkg in need.items():
        try:
            __import__(mod)
        except ImportError:
            missing.append(pkg)
    return missing


# -- Rate limiting -------------------------------------------------------------
class RateLimiter:
    """At most ``max_runs`` active runs per process, at least ``min_interval``
    seconds apart (plus jitter). Refuses instead of queueing past the cap."""

    def __init__(self, min_interval: float = 30.0, max_runs: int = 10,
                 jitter: float = 5.0, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep,
                 rand: Callable[[float, float], float] = random.uniform):
        self.min_interval = max(0.0, float(min_interval))
        self.max_runs = int(max_runs)
        self.jitter = max(0.0, float(jitter))
        self.clock, self.sleep, self.rand = clock, sleep, rand
        self.runs = 0
        self._last: float | None = None
        self._lock = threading.Lock()  # MCP tool calls can run concurrently

    def acquire(self) -> dict[str, Any]:
        with self._lock:
            return self._acquire()

    def _acquire(self) -> dict[str, Any]:
        if self.runs >= self.max_runs:
            return {"ok": False, "reason": f"active-run cap reached ({self.max_runs} "
                    "this session); restart the connector to reset"}
        waited = 0.0
        if self._last is not None:
            due = self._last + self.min_interval + self.rand(0, self.jitter)
            waited = max(0.0, due - self.clock())
            if waited:
                self.sleep(waited)
        self._last = self.clock()
        self.runs += 1
        return {"ok": True, "waited": round(waited, 2), "run": self.runs}

    def pause(self) -> None:
        """Short human-ish gap between the probes of one run."""
        self.sleep(self.rand(0.5, 2.0))


# -- DNS pre-flight ---------------------------------------------------------------
class ProbeFailed(Exception):
    """A probe got no answer at all; the message says why (recorded, not hidden)."""


def resolve_host(host: str, lifetime: float = 8.0) -> dict[str, Any]:  # pragma: no cover - network
    """Resolve ``host`` to IPv4 through the system resolver (i.e. the VPN's, once
    the egress guard has passed). Sends nothing to the target itself.

    Returns ``{"rcode": NOERROR|NXDOMAIN|SERVFAIL|TIMEOUT|NODATA|ERROR, "a": [...]}``.
    An IP literal is returned as-is with rcode ``IP``."""
    if _is_ip(host):
        return {"rcode": "IP", "a": [host]}
    try:
        import dns.exception
        import dns.resolver
    except ImportError:  # dnspython is a declared dependency; degrade to the OS
        ip = _ipv4(host)
        return {"rcode": "NOERROR" if ip else "ERROR", "a": [ip] if ip else [],
                "note": "dnspython missing; OS resolver can't tell NXDOMAIN from other failures"}
    try:
        ans = dns.resolver.resolve(host, "A", lifetime=lifetime)
    except dns.resolver.NXDOMAIN:
        return {"rcode": "NXDOMAIN", "a": []}
    except dns.resolver.NoAnswer:
        return {"rcode": "NODATA", "a": []}
    except dns.resolver.NoNameservers:
        return {"rcode": "SERVFAIL", "a": []}
    except dns.exception.Timeout:
        return {"rcode": "TIMEOUT", "a": []}
    except Exception as exc:  # noqa: BLE001
        return {"rcode": "ERROR", "a": [], "note": type(exc).__name__}
    return {"rcode": "NOERROR", "a": sorted({r.to_text() for r in ans})}


def dns_failure(res: dict[str, Any] | None) -> str | None:
    """Human reason when a resolution result means 'nothing to probe', else None."""
    if not res:
        return None
    if res.get("a"):
        return None
    rcode = res.get("rcode") or "ERROR"
    return {
        "NXDOMAIN": "dns: NXDOMAIN (the name does not exist; domain dead, "
                    "expired or suspended)",
        "NODATA": "dns: no A record (name exists but has no IPv4 address)",
        "SERVFAIL": "dns: SERVFAIL (its nameservers failed or refused; "
                    "often a broken or pulled delegation)",
        "TIMEOUT": "dns: timeout (no answer from its nameservers)",
    }.get(rcode, f"dns: resolution failed ({rcode})")


# -- Real extractors ------------------------------------------------------------
def _ipv4(host: str) -> str | None:
    try:
        return str(ipaddress.IPv4Address(host))
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return None
    return infos[0][4][0] if infos else None


def default_extractors(timeout: int = 15, jarm: bool = False) -> dict[str, Callable]:  # pragma: no cover - network
    from curl_cffi import requests as creq
    from curl_cffi import CurlOpt

    state: dict[str, Any] = {"scheme": None}
    opts = {CurlOpt.IPRESOLVE: 1}  # CURL_IPRESOLVE_V4

    def _get(url: str, cap: int):
        """One GET, no redirects, body read up to ``cap`` bytes."""
        r = creq.get(url, impersonate=IMPERSONATE, timeout=timeout, verify=False,
                     allow_redirects=False, curl_options=opts, stream=True)
        try:
            buf = bytearray()
            for chunk in r.iter_content():
                buf += chunk
                if len(buf) > cap:
                    break
            truncated = len(buf) > cap
            return r.status_code, dict(r.headers), bytes(buf[:cap]), truncated
        finally:
            r.close()

    def http(host: str) -> dict[str, Any]:
        errs = []
        for scheme in ("https", "http"):
            try:
                status, headers, body, truncated = _get(f"{scheme}://{host}/", MAX_BODY)
            except Exception as exc:  # noqa: BLE001 - try plain HTTP once, then give up
                errs.append(f"{scheme}: {type(exc).__name__}: {_clip(exc)}")
                continue
            state["scheme"] = scheme
            hdr = {k.lower(): v for k, v in headers.items()}
            return {
                "scheme": scheme,
                "status": status,
                "server": _clip(hdr.get("server")),
                "location": _clip(hdr.get("location")),
                "title": _extract_title(body.decode("utf-8", "ignore")),
                "body_sha256": hashlib.sha256(body).hexdigest(),
                "body_truncated": truncated,
            }
        # Never return an empty dict for "no answer": that reads as "nothing there".
        raise ProbeFailed("; ".join(errs) or "no response")

    def favicon(host: str) -> bytes | None:
        scheme = state["scheme"]
        if not scheme:  # the site didn't answer at all; don't knock again
            return None
        try:
            status, _, body, truncated = _get(f"{scheme}://{host}/favicon.ico", MAX_FAVICON)
        except Exception:  # noqa: BLE001
            return None
        return body if status == 200 and body and not truncated else None

    def tls(host: str) -> dict[str, Any]:
        ip = _ipv4(host)
        if not ip:
            raise ProbeFailed("could not resolve an IPv4 address")
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sni = None if _is_ip(host) else host
        with socket.create_connection((ip, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni) as tsock:
                der = tsock.getpeercert(binary_form=True)
        return cert_summary(der) if der else {}

    def jarm_fn(host: str) -> str | None:
        from jarm.scanner.scanner import Scanner
        from jarm.connection.connection import Connection
        value, _, _ = Scanner.scan(host, 443, timeout=timeout, proxy="ignore",
                                   address_family=Connection.AddressFamily.AF_INET,
                                   concurrency=1, suppress=True)
        return None if not value or value == JARM_FAILED else value

    ex: dict[str, Callable] = {"http": http, "favicon": favicon, "tls": tls}
    if jarm:
        ex["jarm"] = jarm_fn
    return ex


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def cert_summary(der: bytes) -> dict[str, Any]:
    """sha256 always; serial/issuer/subject when ``cryptography`` is installed."""
    out: dict[str, Any] = {"sha256": hashlib.sha256(der).hexdigest(),
                           "serial": None, "issuer": None, "subject": None}
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
    except ImportError:
        return out
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception:  # noqa: BLE001
        return out

    def _cn(name):
        attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        return attrs[0].value if attrs else None

    out.update(serial=str(cert.serial_number), issuer=_clip(_cn(cert.issuer)),
               subject=_clip(_cn(cert.subject)))
    return out
