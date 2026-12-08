# Gray Fox — sample hunt output

> **Illustrative sample, generated offline from test fixtures.**
> Produced by [`generate_sample.py`](generate_sample.py) with every network call
> faked. All indicators are documentation-reserved (`.example`, 192.0.2.0/24,
> 198.51.100.0/24, 203.0.113.0/24): they are not real infrastructure and are not
> attributed to any actor.

## 1. Domain seed, with the Station bridge

`grayfox hunt login-portal.example --station --format mermaid`

The seed pivots on its certificate (crt.sh SANs), its rare nameservers
(reverse-NS) and passive DNS (VirusTotal + OTX). `198.51.100.77` was reported by
one passive-DNS source only, so corroboration dropped it. `203.0.113.50` is a
shared-CDN edge, so the Station bridge **refused** that edge (confidence `none`).

```mermaid
graph LR
  n0["login-portal.example (seed)<br/>(suspicious)"]
  class n0 seed;
  n1["mail.login-portal.example"]
  n2["portal-sync.example<br/>(suspicious)"]
  class n2 suspicious;
  n3["account-verify.example"]
  n4["billing-update.example"]
  n5["192.0.2.10<br/>(malicious)"]
  class n5 malicious;
  n6["203.0.113.50<br/>(benign)"]
  n0 -->|cert| n1
  n0 -->|cert| n2
  n0 -->|ns| n3
  n0 -->|ns| n4
  n0 -->|pdns| n5
  n0 -->|pdns| n6
  classDef seed fill:#cfe2f3,stroke:#3b78c3;
  classDef malicious fill:#f4c7c3,stroke:#c0392b;
  classDef suspicious fill:#fde8c8,stroke:#e67e22;
```

| Node | Pivot | Confidence | Note |
|---|---|---|---|
| `mail.login-portal.example` | cert | high |  |
| `portal-sync.example` | cert | high |  |
| `account-verify.example` | ns | low |  |
| `billing-update.example` | ns | low |  |
| `192.0.2.10` | pdns | low |  |
| `203.0.113.50` | pdns | none | lands on shared CDN infrastructure — not attributable |

Enrichment summary (`--format json`, excerpt):

```json
{
  "station_available": true,
  "enriched": 7,
  "shared_infra_nodes": 1,
  "edges_refused": 1,
  "shared_host_leads": 0,
  "shared_host_promoted": 0,
  "bulletproof_edges": 0,
  "verdicts": {
    "suspicious": 2,
    "malicious": 1,
    "benign": 1
  }
}
```

## 2. Signature seed (favicon hash via Shodan)

`grayfox hunt favicon:-1234567890 --format mermaid`

Three Shodan matches collapse to two nodes: the same IP seen on two ports is
deduplicated, and its ports are merged.

```mermaid
graph LR
  n0["favicon:-1234567890 (seed)"]
  class n0 seed;
  n1["198.51.100.21<br/>panel.example"]
  n2["198.51.100.22"]
  n0 -->|favicon| n1
  n0 -->|favicon| n2
  classDef seed fill:#cfe2f3,stroke:#3b78c3;
  classDef malicious fill:#f4c7c3,stroke:#c0392b;
  classDef suspicious fill:#fde8c8,stroke:#e67e22;
```

```csv
src,dst,pivot,confidence
favicon:-1234567890,198.51.100.21,favicon,high
favicon:-1234567890,198.51.100.22,favicon,high
```
