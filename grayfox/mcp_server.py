"""Gray Fox MCP server — expose passive-first infrastructure hunting as MCP tools.

Tools:
    fingerprint   passive signatures (favicon / JARM / cert / NS) for one host
    hunt          pivot a seed into a corroborated infrastructure cluster
    status        which API keys resolve + whether the Station bridge is available

With enrich=True, `hunt` runs the Station enrichment bridge: nodes get Station
verdicts/scores, and edges landing on shared CDN infrastructure are refused
(Station's CDN tagging), so Gray Fox never attributes a cluster to Cloudflare/
Akamai/Fastly just because unrelated sites share an edge IP. This composes Gray
Fox with Station and Pathfinder into one investigation.

Run:  pip install -e ".[mcp]"   then   grayfox-mcp
"""
from __future__ import annotations

import secrets
import time
from typing import Optional

from . import __version__, active, config, egress, graph, greynoise
from .enrich import new_ledger, station_bridge
from .fingerprint import fingerprint as _fingerprint_fn
from .fingerprint import parse_seed as _parse_seed
from .hunt import hunt as _hunt_fn
from .pivots import ns
from .shodan_client import ShodanClient

SERVER_NAME = "GrayFox"


# --------------------------------------------------------------------------- #
# Pure logic — no MCP dependency, unit-testable.
# --------------------------------------------------------------------------- #
def _deps() -> dict:
    key = config.shodan_key()
    return {
        "shodan": ShodanClient(key) if key else None,
        "vt_key": config.vt_key(),
        "otx_key": config.otx_key(),
        "validin_key": config.validin_key(),
        "ht_key": config.hackertarget_key(),
        "gn_key": config.greynoise_key(),
        "ns_reverse": ns.mnemonic_reverse(),
    }


def _chain(hooks):
    def run(cluster):
        for h in hooks:
            cluster = h(cluster)
        return cluster
    return run


# Active runs need two calls: a preview (which issues a one-time token bound to
# host + jarm) and a confirm that presents it. A single call can't both preview
# and fire, so whoever approves the second call has seen what it will touch.
_TOKEN_TTL = 600  # seconds
_tokens: dict[str, tuple[str, bool, float]] = {}
_limiter: Optional[active.RateLimiter] = None


def _get_limiter() -> active.RateLimiter:
    global _limiter
    if _limiter is None:
        _limiter = active.RateLimiter(min_interval=config.active_min_interval(),
                                      max_runs=config.active_max_runs())
    return _limiter


def _active_deps() -> dict:
    """Production wiring for an active run; tests monkeypatch this."""
    return {"guard": egress.from_config(config),
            "extractors_fn": active.default_extractors,
            "missing": active.missing_deps,
            "limiter": _get_limiter(),
            "resolver": active.resolve_host,
            "clock": time.time}


def _fingerprint_active(seed: str, confirm: bool, jarm: bool,
                        token: str | None) -> dict:
    d = _active_deps()
    missing = d["missing"](jarm)
    if missing:
        return {"gate": "deps_missing", "refused": True, "probes_sent": [],
                "reason": "active mode refuses to run without its OPSEC "
                          "dependencies: pip install " + " ".join(missing)}
    try:
        host = _parse_seed(seed).get("host")
    except Exception:  # noqa: BLE001
        host = None
    if not host:
        return {"error": f"could not parse a host from seed: {seed!r}"}

    now = d["clock"]()
    for k in [k for k, v in _tokens.items() if v[2] < now]:
        _tokens.pop(k, None)

    if not confirm:
        out = _fingerprint_fn(seed, active=True, confirm=False, jarm=jarm,
                              guard=d["guard"], resolver=d.get("resolver"))
        # No token for a host that doesn't resolve: there is nothing to probe.
        if out.get("egress", {}).get("ok") and out.get("gate") == "confirm_required":
            tok = secrets.token_urlsafe(9)
            _tokens[tok] = (host, jarm, now + _TOKEN_TTL)
            out["confirm_token"] = tok
            out["message"] += (" Confirm by calling fingerprint again with "
                               "confirm=True and this confirm_token "
                               f"(valid {_TOKEN_TTL // 60} min, single use).")
        return out

    entry = _tokens.pop(token or "", None)
    if entry is None or entry[0] != host or entry[1] != jarm or entry[2] < now:
        return {"gate": "token_required", "refused": True, "probes_sent": [],
                "reason": "confirm=True needs the confirm_token from a preview "
                          "of this same host and jarm setting (run with "
                          "active=True, confirm=False first)"}
    return _fingerprint_fn(seed, active=True, confirm=True, jarm=jarm,
                           extractors=d["extractors_fn"](jarm=jarm),
                           guard=d["guard"], limiter=d["limiter"],
                           resolver=d.get("resolver"))


def _fingerprint(seed: str, active: bool = False, confirm: bool = False,
                 jarm: bool = False, confirm_token: str | None = None) -> dict:
    if active:
        return _fingerprint_active(seed, confirm, jarm, confirm_token)
    d = _deps()
    if not d["shodan"]:
        return {"error": "passive fingerprint needs a Shodan key (set SHODAN_API_KEY)"}
    return _fingerprint_fn(seed, shodan=d["shodan"])


def _hunt(seed: str, format: str = "json", max_results: int = 100,
          node_cap: int = 200, enrich: bool = False, drop_noise: bool = False,
          enrich_budget: int = 12, enrich_full: bool = False) -> dict:
    d = _deps()
    ledger = new_ledger()  # per-hunt Station quota ledger (None without Station)
    hooks = []
    if enrich:       # Station bridge first: verdicts + CDN refusal; carries GreyNoise for its nodes
        hooks.append(station_bridge(budget=enrich_budget, ledger=ledger,
                                    full=enrich_full, scarce_top=config.scarce_top()))
    if d["gn_key"]:  # passive noise tagging, capped per hunt, top-risk nodes first
        hooks.append(lambda c: greynoise.annotate_cluster(
            c, key=d["gn_key"], limit=config.greynoise_node_limit(), ledger=ledger))
    hook = _chain(hooks) if hooks else None

    result = _hunt_fn(
        seed, shodan=d["shodan"], vt_key=d["vt_key"], otx_key=d["otx_key"],
        validin_key=d["validin_key"],
        ht_key=d["ht_key"], ns_reverse=d["ns_reverse"],
        max_results=max_results, node_cap=node_cap, enrich=hook, ledger=ledger,
    )
    if drop_noise:
        result = greynoise.drop_noise(result)
    result["quota"] = _quota_block(ledger, d["shodan"], result)
    if format == "json":
        return result
    return {"format": format, "seed": result.get("seed"),
            "rendered": graph.render(result, format), "quota": result["quota"]}


def _quota_block(ledger, shodan, result: dict) -> dict:
    """Per-source usage for this hunt, e.g. ``shodan-query 2/50 · greynoise 4/25``."""
    if shodan is not None and ledger is not None:
        ledger.note("shodan-query", shodan.queries_used, shodan.query_cap)
    gn = result.get("greynoise_check") or {}
    if ledger is None:
        parts = []
        if shodan is not None:
            parts.append(f"shodan-query {shodan.queries_used}/{shodan.query_cap}")
        if gn:
            parts.append(f"greynoise {gn.get('checked', 0)} nodes")
        return {"line": " · ".join(parts) or "no metered lookups", "meters": {},
                "skipped_sources": [],
                "note": "Station not importable: only Shodan and GreyNoise node caps apply"}
    q = ledger.to_dict()
    if gn.get("not_checked") and not any(x["source"] == "greynoise"
                                         for x in q["skipped_sources"]):
        q["skipped_sources"].append({"source": "greynoise",
                                     "skipped_lookups": gn["not_checked"],
                                     "reason": gn.get("reason")})
    return q


def _status() -> dict:
    station = False
    try:
        import ioc_enrich  # noqa: F401
        station = True
    except Exception:  # noqa: BLE001
        station = False
    return {"version": __version__, "keys": config.key_status(),
            "station_bridge_available": station,
            "active_mode": {**config.active_status(),
                            "missing_deps": active.missing_deps(jarm=True)}}


# --------------------------------------------------------------------------- #
# MCP wiring — supports mcp 2.x (MCPServer) and legacy 1.x (FastMCP).
# --------------------------------------------------------------------------- #
try:  # mcp >= 2.0
    from mcp.server.mcpserver import MCPServer as _Server
except Exception:  # noqa: BLE001
    try:  # mcp 1.x
        from mcp.server.fastmcp import FastMCP as _Server
    except Exception:  # noqa: BLE001
        _Server = None


def build_server():
    if _Server is None:
        raise RuntimeError(
            "The 'mcp' package is required to run the Gray Fox server. "
            "Install it with:  pip install -e \".[mcp]\"")
    mcp = _Server(SERVER_NAME)

    @mcp.tool()
    def fingerprint(seed: str, active: bool = False, confirm: bool = False,
                    jarm: bool = False, confirm_token: str = "") -> dict:
        """Passive-first fingerprint of a host: favicon hash, JARM, TLS cert and
        nameservers, pulled from Shodan without touching the target.

        active=True CONNECTS TO THE TARGET and needs the analyst's explicit
        go-ahead. It is two calls: first active=True, confirm=False returns a
        preview (probes + verified VPN egress) and a confirm_token; only after
        the analyst approves, call again with confirm=True and that token.
        Refused unless a VPN tunnel is up and the egress ASN is not the home
        ASN. The host is resolved (through the tunnel) first: a name that
        doesn't resolve comes back as gate=dns_unresolved with the DNS result
        (NXDOMAIN / SERVFAIL / timeout / no A record), marked inconclusive,
        sends no probe and doesn't use one of the 10 session runs. A run where
        no probe got data is status=inconclusive with the reason. jarm=True adds 10 recognisable JARM handshakes; prefer the passive
        Shodan JARM and leave it off unless the analyst asks for it."""
        return _fingerprint(seed, active, confirm, jarm, confirm_token or None)

    @mcp.tool()
    def hunt(seed: str, format: str = "json", max_results: int = 100,
             enrich: bool = False, drop_noise: bool = False,
             enrich_full: bool = False) -> dict:
        """Pivot a seed (domain, IP, url:, or a signature favicon:/jarm:/cert:)
        into a corroborated infrastructure cluster via passive sources (favicon/
        JARM/cert/passive-DNS/nameserver), with weak passive-DNS hits weighted by
        cross-source corroboration. format: json | dot | mermaid | csv | maltego.
        enrich=True adds Station verdicts and refuses edges that land on shared
        CDN infrastructure (not attributable). drop_noise=True removes nodes
        GreyNoise flags as internet background noise.

        Quota: every metered source draws on a per-hunt budget (STATION_BUDGET_*);
        `quota.line` reports usage (e.g. "shodan-query 2/50 · greynoise 4/25") and
        `quota.skipped_sources` lists any source whose budget ran out. Enrichment
        is tiered: cheap sources on every node, VirusTotal / GreyNoise / Shodan /
        urlscan only on the seed and top-risk nodes; enrich_full=True spends them
        on every enriched node."""
        return _hunt(seed, format=format, max_results=max_results,
                     enrich=enrich, drop_noise=drop_noise, enrich_full=enrich_full)

    @mcp.tool()
    def status() -> dict:
        """Report which API keys resolve (by name only, never values) and whether
        the Station enrichment bridge is importable."""
        return _status()

    return mcp


def main() -> None:
    build_server().run()


if __name__ == "__main__":
    main()
