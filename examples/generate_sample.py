"""Regenerate examples/sample_hunt.md — an ILLUSTRATIVE, fully offline Gray Fox run.

Every network dependency of ``grayfox.hunt`` (crt.sh, passive DNS, nameserver
lookups, Shodan, Station enrichment) is replaced with an in-process fake, exactly
as the test suite does. No request leaves the machine and no key is read.

All indicators are documentation-reserved values (RFC 2606 ``.example`` names,
RFC 5737 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 addresses). They are
not real infrastructure and are not attributed to any actor.

    python examples/generate_sample.py      # writes examples/sample_hunt.md
"""
from __future__ import annotations

import json
from pathlib import Path

from grayfox import graph
from grayfox.enrich import station_bridge
from grayfox.hunt import hunt

SEED = "login-portal.example"


# --- fakes (stand-ins for the network) --------------------------------------
def fake_crt(url, params):
    """crt.sh: one certificate whose SANs name sibling domains."""
    return [{"common_name": SEED,
             "name_value": "login-portal.example\nportal-sync.example\n"
                           "mail.login-portal.example"}]


def fake_dns(url, headers=None):
    """Passive DNS. 192.0.2.10 and 203.0.113.50 are seen by two sources
    (VirusTotal + OTX) and survive corroboration; 198.51.100.77 is seen by
    VirusTotal only and is dropped."""
    if "virustotal" in url:
        return {"data": [{"attributes": {"ip_address": ip, "host_name": SEED}}
                         for ip in ("192.0.2.10", "203.0.113.50", "198.51.100.77")]}
    if "alienvault" in url:
        return {"passive_dns": [{"address": ip, "hostname": SEED}
                                for ip in ("192.0.2.10", "203.0.113.50")]}
    return {}


def fake_ns_resolver(domain):
    return ["ns1.quietdns.example", "ns2.quietdns.example"]


def fake_ns_reverse(ns):
    return ["account-verify.example", "billing-update.example", SEED]


FAKE_STATION = {  # what Station's enrichment would return for each node
    SEED: {"verdict": "suspicious", "risk_score": 48},
    "192.0.2.10": {"verdict": "malicious", "risk_score": 71},
    "203.0.113.50": {"verdict": "benign", "risk_score": 2,
                     "hosting": "shared-cdn:Example CDN"},
    "portal-sync.example": {"verdict": "suspicious", "risk_score": 35},
}


class FakeShodan:
    """Shodan favicon search for the signature-seed example."""

    def favicon_search(self, h, page=1):
        if page > 1:
            return {"matches": []}
        return {"matches": [
            {"ip_str": "198.51.100.21", "hostnames": ["panel.example"], "port": 443},
            {"ip_str": "198.51.100.22", "hostnames": [], "port": 8443},
            {"ip_str": "198.51.100.21", "hostnames": ["panel.example"], "port": 8080},
        ]}

    def jarm_search(self, j, page=1):
        return {"matches": []}


def main() -> str:
    bridge = station_bridge(enrich_fn=lambda ind: FAKE_STATION.get(ind, {}),
                            cdn_fn=lambda *t: None, hosting_fn=lambda *t: None)
    domain = hunt(SEED, crt_http=fake_crt, dns_http=fake_dns,
                  dns_text_http=lambda url: "", vt_key="fake",
                  ns_resolver=fake_ns_resolver, ns_reverse=fake_ns_reverse,
                  enrich=bridge)
    fav = hunt("favicon:-1234567890", shodan=FakeShodan())

    edges = "\n".join(
        f"| `{e['dst']}` | {e['pivot']} | {e['confidence']} | "
        f"{e.get('reason') or e.get('note') or ''} |"
        for e in domain["edges"]
    )
    md = f"""# Gray Fox — sample hunt output

> **Illustrative sample, generated offline from test fixtures.**
> Produced by [`generate_sample.py`](generate_sample.py) with every network call
> faked. All indicators are documentation-reserved (`.example`, 192.0.2.0/24,
> 198.51.100.0/24, 203.0.113.0/24): they are not real infrastructure and are not
> attributed to any actor.

## 1. Domain seed, with the Station bridge

`grayfox hunt {SEED} --station --format mermaid`

The seed pivots on its certificate (crt.sh SANs), its rare nameservers
(reverse-NS) and passive DNS (VirusTotal + OTX). `198.51.100.77` was reported by
one passive-DNS source only, so corroboration dropped it. `203.0.113.50` is a
shared-CDN edge, so the Station bridge **refused** that edge (confidence `none`).

```mermaid
{graph.render(domain, "mermaid")}
```

| Node | Pivot | Confidence | Note |
|---|---|---|---|
{edges}

Enrichment summary (`--format json`, excerpt):

```json
{json.dumps(domain["enrichment"], indent=2)}
```

## 2. Signature seed (favicon hash via Shodan)

`grayfox hunt favicon:-1234567890 --format mermaid`

Three Shodan matches collapse to two nodes: the same IP seen on two ports is
deduplicated, and its ports are merged.

```mermaid
{graph.render(fav, "mermaid")}
```

```csv
{graph.render(fav, "csv")}
```
"""
    out = Path(__file__).with_name("sample_hunt.md")
    out.write_text(md, encoding="utf-8")
    return str(out)


if __name__ == "__main__":
    print(main())
