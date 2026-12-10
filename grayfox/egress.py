"""Egress guard: refuse active probes unless traffic is leaving through a tunnel.

An active probe tells the target *where* it came from. Gray Fox therefore checks,
before anything touches the target, that:

  a) the public egress ASN is **not** one of your home ASNs (``GRAYFOX_HOME_ASN``),
     looked up from a neutral IP-info service (never the target), and
  b) a VPN tunnel adapter is up (WireGuard / TUN / TAP and common VPN client names by default;
     override with ``GRAYFOX_TUNNEL_IFACES``).

It fails **closed**: a missing home ASN, an IP-info service that can't be reached,
an unparseable answer or a missing ``psutil`` all refuse the probe with a reason.
The ASN is compared instead of the IP because residential IPs change.

Every network or OS call is injectable so tests never touch the network.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Iterable

# Common adapter-name fragments across VPN clients (vendor-neutral list).
DEFAULT_TUNNEL_PATTERNS = ("wireguard", "wg", "wintun", "openvpn", "tun", "tap", "utun",
                           "proton", "mullvad", "nordlynx", "expressvpn", "surfshark")
# Always-up OS pseudo-tunnels that would otherwise match "tun"/"tap".
IGNORED_INTERFACES = ("teredo", "isatap", "6to4", "loopback")

# Neutral IP-info services (not the target). Tried in order; first parseable wins.
LOOKUP_URLS = ("https://ipinfo.io/json", "https://ifconfig.co/json")

_ASN_RE = re.compile(r"^\s*(?:AS)?(\d{1,10})\b", re.IGNORECASE)


def normalize_asn(value: Any) -> str | None:
    """'AS12345 Foo', 'as12345', 12345 -> 'AS12345'. Anything else -> None."""
    if value is None:
        return None
    m = _ASN_RE.match(str(value))
    return f"AS{int(m.group(1))}" if m else None


def parse_home_asns(raw: str | None) -> list[str]:
    """Comma/space separated list of home ASNs -> normalized list."""
    if not raw:
        return []
    out = []
    for part in re.split(r"[,\s]+", raw):
        asn = normalize_asn(part)
        if asn and asn not in out:
            out.append(asn)
    return out


def _parse_lookup(data: dict[str, Any]) -> dict[str, Any] | None:
    """Pull ip/asn/org out of an ipinfo.io or ifconfig.co JSON answer."""
    if not isinstance(data, dict):
        return None
    ip = data.get("ip")
    # ipinfo: org = "AS12345 Provider";  ifconfig.co: asn = "AS12345", asn_org
    asn = normalize_asn(data.get("asn")) or normalize_asn(data.get("org"))
    org = data.get("asn_org") or data.get("org")
    if not ip or not asn:
        return None
    return {"ip": str(ip), "asn": asn, "org": org}


def default_lookup(timeout: int = 8) -> Callable[[], dict[str, Any] | None]:  # pragma: no cover - network
    """Ask a neutral IP-info service for our public egress. None on any failure.

    Forced over IPv4, the same family the probes use, so the answer describes the
    path the probes will take (an untunnelled IPv6 path can't hide behind it)."""
    def lookup() -> dict[str, Any] | None:
        try:
            from curl_cffi import requests as creq
            from curl_cffi import CurlOpt
        except ImportError:
            return None
        for url in LOOKUP_URLS:
            try:
                r = creq.get(url, timeout=timeout, impersonate="chrome",
                             headers={"Accept": "application/json"},
                             curl_options={CurlOpt.IPRESOLVE: 1})  # CURL_IPRESOLVE_V4
                if r.ok:
                    parsed = _parse_lookup(r.json())
                    if parsed:
                        return parsed
            except Exception:  # noqa: BLE001 - fail closed, try the next service
                continue
        return None
    return lookup


def default_interfaces() -> Callable[[], dict[str, bool] | None]:  # pragma: no cover - OS
    """Return {interface_name: is_up}. None if psutil isn't installed (fail closed)."""
    def interfaces() -> dict[str, bool] | None:
        try:
            import psutil
        except ImportError:
            return None
        try:
            return {name: bool(st.isup) for name, st in psutil.net_if_stats().items()}
        except Exception:  # noqa: BLE001
            return None
    return interfaces


class EgressGuard:
    """Decides whether an active probe may leave this machine."""

    def __init__(
        self,
        home_asns: Iterable[str],
        lookup: Callable[[], dict[str, Any] | None],
        interfaces: Callable[[], dict[str, bool] | None],
        tunnel_patterns: Iterable[str] = DEFAULT_TUNNEL_PATTERNS,
    ):
        self.home_asns = [a for a in (normalize_asn(x) for x in home_asns) if a]
        self.lookup = lookup
        self.interfaces = interfaces
        self.patterns = tuple(p.lower() for p in tunnel_patterns if p)

    # -- (b) tunnel adapter, local and cheap: re-run before every probe ------
    def tunnel(self) -> dict[str, Any]:
        try:
            ifaces = self.interfaces()
        except Exception:  # noqa: BLE001
            ifaces = None
        if ifaces is None:
            return {"ok": False, "reason": "cannot list network interfaces "
                    "(install psutil: pip install psutil)"}
        up = sorted(
            n for n, is_up in ifaces.items()
            if is_up
            and any(p in n.lower() for p in self.patterns)
            and not any(x in n.lower() for x in IGNORED_INTERFACES))
        if not up:
            return {"ok": False, "reason": "no VPN tunnel interface is up "
                    f"(looked for: {', '.join(self.patterns)})"}
        return {"ok": True, "interfaces": up}

    # -- (a)+(b) full check: before a run and again after it ----------------
    def check(self) -> dict[str, Any]:
        if not self.home_asns:
            return {"ok": False, "reason": "GRAYFOX_HOME_ASN is not set; refusing "
                    "because there is nothing to compare the egress against"}
        tun = self.tunnel()
        if not tun["ok"]:
            return {"ok": False, "reason": tun["reason"]}
        try:
            info = self.lookup()
        except Exception:  # noqa: BLE001
            info = None
        if not info or not normalize_asn(info.get("asn")):
            return {"ok": False, "reason": "could not determine public egress ASN "
                    "(IP-info lookup failed); refusing"}
        asn = normalize_asn(info["asn"])
        if asn in self.home_asns:
            # Don't echo the ASN: refusal reasons end up in chat and reports.
            return {"ok": False, "reason": "egress ASN matches a configured home "
                    "ASN; the VPN is not carrying traffic"}
        return {"ok": True, "ip": info.get("ip"), "asn": asn,
                "org": info.get("org"), "tunnel": tun["interfaces"]}


def from_config(cfg: Any) -> EgressGuard:  # pragma: no cover - wiring
    """Build the production guard from Gray Fox config."""
    raw_patterns = cfg.get("GRAYFOX_TUNNEL_IFACES")
    patterns = ([p.strip() for p in raw_patterns.split(",") if p.strip()]
                if raw_patterns else DEFAULT_TUNNEL_PATTERNS)
    return EgressGuard(
        home_asns=parse_home_asns(cfg.get("GRAYFOX_HOME_ASN")),
        lookup=default_lookup(),
        interfaces=default_interfaces(),
        tunnel_patterns=patterns,
    )
