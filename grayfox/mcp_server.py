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

from typing import Optional

from . import __version__, config, graph, greynoise
from .enrich import station_bridge
from .fingerprint import fingerprint as _fingerprint_fn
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


def _fingerprint(seed: str, active: bool = False) -> dict:
    if active:
        # Active touches the host directly; the tool call is the confirmation.
        return _fingerprint_fn(seed, active=True, confirm=True)
    d = _deps()
    if not d["shodan"]:
        return {"error": "passive fingerprint needs a Shodan key (set SHODAN_API_KEY)"}
    return _fingerprint_fn(seed, shodan=d["shodan"])


def _hunt(seed: str, format: str = "json", max_results: int = 100,
          node_cap: int = 200, enrich: bool = False, drop_noise: bool = False,
          enrich_budget: int = 12) -> dict:
    d = _deps()
    hooks = []
    if d["gn_key"]:  # baseline passive noise tagging whenever a GN key exists
        hooks.append(lambda c: greynoise.annotate_cluster(c, key=d["gn_key"]))
    if enrich:       # full Station bridge: verdicts + shared-CDN pivot refusal
        hooks.append(station_bridge(budget=enrich_budget))
    hook = _chain(hooks) if hooks else None

    result = _hunt_fn(
        seed, shodan=d["shodan"], vt_key=d["vt_key"], otx_key=d["otx_key"],
        validin_key=d["validin_key"],
        ht_key=d["ht_key"], ns_reverse=d["ns_reverse"],
        max_results=max_results, node_cap=node_cap, enrich=hook,
    )
    if drop_noise:
        result = greynoise.drop_noise(result)
    if format == "json":
        return result
    return {"format": format, "seed": result.get("seed"),
            "rendered": graph.render(result, format)}


def _status() -> dict:
    station = False
    try:
        import ioc_enrich  # noqa: F401
        station = True
    except Exception:  # noqa: BLE001
        station = False
    return {"version": __version__, "keys": config.key_status(),
            "station_bridge_available": station}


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
    def fingerprint(seed: str, active: bool = False) -> dict:
        """Passive-first fingerprint of a host: favicon hash, JARM, TLS cert and
        nameservers, pulled from Shodan without touching the target. active=True
        connects to the host directly (gated) for a live signature — use only
        when you intend to touch the infrastructure."""
        return _fingerprint(seed, active)

    @mcp.tool()
    def hunt(seed: str, format: str = "json", max_results: int = 100,
             enrich: bool = False, drop_noise: bool = False) -> dict:
        """Pivot a seed (domain, IP, url:, or a signature favicon:/jarm:/cert:)
        into a corroborated infrastructure cluster via passive sources (favicon/
        JARM/cert/passive-DNS/nameserver), with weak passive-DNS hits weighted by
        cross-source corroboration. format: json | dot | mermaid | csv | maltego.
        enrich=True adds Station verdicts and refuses edges that land on shared
        CDN infrastructure (not attributable). drop_noise=True removes nodes
        GreyNoise flags as internet background noise."""
        return _hunt(seed, format=format, max_results=max_results,
                     enrich=enrich, drop_noise=drop_noise)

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
