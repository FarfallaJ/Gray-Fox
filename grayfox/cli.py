"""Command line for Gray Fox: fingerprint a host, or hunt a seed into a cluster."""
from __future__ import annotations

import argparse
import json
import sys

from . import banner, config, graph, greynoise
from .fingerprint import fingerprint
from .hunt import hunt
from .pivots import ns
from .shodan_client import ShodanClient


def _default_deps() -> dict:
    key = config.shodan_key()
    gn_key = config.greynoise_key()
    enrich = (lambda c: greynoise.annotate_cluster(c, key=gn_key)) if gn_key else None
    return {
        "shodan": ShodanClient(key) if key else None,
        "crt_http": None,
        "dns_http": None,
        "dns_text_http": None,
        "vt_key": config.vt_key(),
        "validin_key": config.validin_key(),
        "ht_key": config.hackertarget_key(),
        "ns_resolver": None,
        "ns_reverse": ns.mnemonic_reverse(),
        "enrich": enrich,
    }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="grayfox",
        description="Passive-first C2 / infrastructure hunter.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    f = sub.add_parser("fingerprint", help="Signatures for one host.")
    f.add_argument("seed")
    f.add_argument("--active", action="store_true", help="Connect to the host (gated).")
    f.add_argument("--confirm", action="store_true", help="Confirm an active run.")

    h = sub.add_parser("hunt", help="Pivot a seed into an infrastructure cluster.")
    h.add_argument("seed")
    h.add_argument("--format", default="dot",
                   choices=["dot", "mermaid", "csv", "maltego", "json"])
    h.add_argument("--max", type=int, default=100, help="Max results per pivot.")
    h.add_argument("--node-cap", type=int, default=200, dest="node_cap")
    h.add_argument("--no-enrich", action="store_true",
                   help="Skip GreyNoise pruning / enrichment.")
    h.add_argument("--drop-noise", action="store_true",
                   help="Remove nodes GreyNoise flags as internet noise.")
    return p


def main(argv=None, deps=None) -> int:
    if deps is None:  # real CLI use (tests inject deps); greet on stderr
        banner.print_banner()
    args = _build_parser().parse_args(argv)
    deps = deps or _default_deps()

    if args.cmd == "fingerprint":
        if args.active:
            out = fingerprint(args.seed, active=True, confirm=args.confirm)
        else:
            if not deps.get("shodan"):
                print("error: passive fingerprint needs a Shodan key "
                      "(set SHODAN_API_KEY)", file=sys.stderr)
                return 2
            out = fingerprint(args.seed, shodan=deps["shodan"])
        print(json.dumps(out, indent=2))
        return 0

    if args.cmd == "hunt":
        enrich = None if args.no_enrich else deps.get("enrich")
        result = hunt(
            args.seed,
            shodan=deps.get("shodan"),
            crt_http=deps.get("crt_http"),
            dns_http=deps.get("dns_http"),
            dns_text_http=deps.get("dns_text_http"),
            vt_key=deps.get("vt_key"),
            validin_key=deps.get("validin_key"),
            ht_key=deps.get("ht_key"),
            ns_resolver=deps.get("ns_resolver"),
            ns_reverse=deps.get("ns_reverse"),
            max_results=args.max,
            node_cap=args.node_cap,
            enrich=enrich,
        )
        if args.drop_noise:
            result = greynoise.drop_noise(result)
        print(graph.render(result, args.format))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
