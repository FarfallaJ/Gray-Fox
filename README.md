# Gray Fox: passive-first C2 infrastructure hunter

Give Gray Fox one seed — a domain, IP, URL, or a raw signature (favicon hash,
JARM, certificate) — and it surfaces the rest of an adversary's infrastructure
by pivoting on the fingerprints operators reuse across hosts. It is built for
threat hunters and CTI analysts who need to turn one known-bad host into a
**corroborated, explainable infrastructure cluster** without touching the
target: every pivot reads data third parties have already collected, weak hits
must be confirmed by more than one source, and pivots that land on shared CDN
edges are refused rather than mis-attributed.

[![tests](https://github.com/FarfallaJ/Gray-Fox/actions/workflows/tests.yml/badge.svg)](https://github.com/FarfallaJ/Gray-Fox/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

**Part of the CTI toolkit:**
[Station](https://github.com/FarfallaJ/cti-ioc-enrichment) (IOC enrichment) ·
[Pathfinder](https://github.com/FarfallaJ/pathfinder) (URL / phishing analysis) ·
**Gray Fox** (infrastructure hunting) ·
[Oxcart](https://github.com/FarfallaJ/Oxcart) (all-source fusion — start here)

---

## Quick start (bring your own keys)

Gray Fox ships with **no** API keys. Keys stay on your machine (environment
variables or a gitignored `.env`) and are never committed.

```bash
git clone https://github.com/FarfallaJ/Gray-Fox.git
cd Gray-Fox
pip install -e .                       # installs the grayfox command

cp .env.example .env                   # add your own keys (all optional)

# Keyless pivots (crt.sh certificates, Mnemonic / HackerTarget passive DNS,
# nameservers) work with no keys at all:
grayfox hunt suspicious-domain.example --format mermaid

# A Shodan key unlocks favicon / JARM pivots and passive host fingerprints:
grayfox hunt favicon:116323821 --format json
```

If you already use [Station](https://github.com/FarfallaJ/cti-ioc-enrichment),
point `IOC_ENRICH_ENV` at its `.env` and Gray Fox reuses the same Shodan /
VirusTotal / OTX / GreyNoise keys — one source of truth, nothing copied.

---

## Example

`grayfox hunt login-portal.example --station --format mermaid` — the seed pivots
on its certificate, its rare nameservers and passive DNS; a single-source
passive-DNS hit is dropped, and an edge onto a shared CDN is refused. GitHub
renders the Mermaid output directly:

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

*Illustrative sample, generated offline from test fixtures with
documentation-reserved values (`.example`, RFC 5737 IPs) — not real
infrastructure.* The full output, with the edge table and enrichment summary, is
in [`examples/sample_hunt.md`](examples/sample_hunt.md); regenerate it with
`python examples/generate_sample.py`.

---

## Capabilities

| Pivot | What it finds | Source(s) | Key needed | Mode |
|---|---|---|---|---|
| **Favicon hash** | hosts serving the same favicon (mmh3) | Shodan | Shodan | passive |
| **JARM** | hosts with the same TLS server fingerprint | Shodan | Shodan | passive |
| **Certificate** | sibling domains named in the same certs' SANs | crt.sh → Certspotter fallback | none | passive |
| **Nameserver / reverse-NS** | domains delegated to the same *rare* nameservers | DNS lookup + Mnemonic passive DNS | none | passive |
| **Passive DNS** | IPs a domain resolved to, or domains that pointed at an IP | VirusTotal, OTX, Mnemonic, HackerTarget, Validin | VT, Validin optional; OTX keyless but uses your key when set (recommended, avoids throttling); Mnemonic / HackerTarget keyless | passive |
| **Host fingerprint** | a host's favicon / JARM / HTTP signatures | Shodan's existing scan | Shodan | passive |
| **Host fingerprint (active)** | favicon / HTTP signatures fetched from the host itself | direct HTTPS | none | **active — gated, needs `--confirm`** |
| **Noise pruning** | flags internet-background scanners | GreyNoise | GreyNoise | passive |
| **Verdicts + CDN refusal** | per-node verdict / risk; refuses shared-CDN edges | Station | Station's keys | passive |

Strong pivots (favicon, JARM, certificate) join at `high` confidence. Weak,
many-to-many pivots (passive DNS, nameservers) join at `low`, and passive-DNS
hits are dropped unless **at least two independent sources** agree.

## Features

- **One seed, any shape** — `domain`, `ip`, `url:`, or a typed signature
  (`favicon:`, `jarm:`, `cert:`).
- **Passive-first** — reads Shodan's existing scan, CT logs and passive DNS;
  never contacts the target unless you explicitly confirm an active probe.
- **Cross-source corroboration** — weak passive-DNS hits need two sources.
- **Shared-infrastructure awareness** — big DNS providers are denylisted from
  the NS pivot; with `--station`, edges onto CDN edges are refused
  (confidence `none`), shared-hosting co-tenants are kept as low-confidence
  leads, and bulletproof hosting is flagged as a real signal.
- **Resilient** — one dead source is recorded in `skipped_pivots` instead of
  aborting the hunt; crt.sh falls back to Certspotter.
- **Credit-aware** — a per-hunt Shodan query cap and capped pagination.
- **Analyst-friendly output** — Graphviz DOT, Mermaid, CSV, Maltego CSV, or JSON;
  renderers are pure strings (no Graphviz binary needed).
- **MCP server** — the same hunt as native tools inside Claude or any MCP client.

## Architecture

```
grayfox/
├── seed.py           # typed-seed parser: domain / ip / url / favicon: / jarm: / cert:
├── config.py         # key loader: env → $GRAYFOX_ENV → .env → $IOC_ENRICH_ENV → ~/.config
├── shodan_client.py  # shared Shodan queries + per-hunt credit cap
├── fingerprint.py    # passive signatures from Shodan; active mode behind the gate
├── pivots/           # one module per pivot -> normalized hits
│   ├── favicon.py  jarm.py      # strong (Shodan)
│   ├── cert.py                  # strong (crt.sh, Certspotter fallback)
│   ├── ns.py                    # weak  (rare-NS + reverse-NS, shared-provider denylist)
│   └── pdns.py                  # weak  (VT / OTX / Mnemonic / Validin / HackerTarget)
├── cluster.py        # corroborate weak hits, dedupe into nodes + edges, node cap
├── hunt.py           # seed -> pivots -> corroborate -> cluster -> enrich hooks
├── greynoise.py      # noise tagging / pruning hook
├── enrich.py         # Station bridge: verdicts + CDN / hosting classification
├── graph.py          # DOT / Mermaid / CSV / Maltego / JSON renderers
├── cli.py            # `grayfox` command
└── mcp_server.py     # `grayfox-mcp` MCP server
```

## Usage

```bash
# Hunt from a typed signature
grayfox hunt favicon:116323821 --format mermaid
grayfox hunt jarm:<62-char-jarm> --format json
grayfox hunt cert:<sha256> --format csv

# Hunt from a host
grayfox hunt suspicious-domain.example --format json
grayfox hunt 203.0.113.7 --format dot > cluster.dot

# Add Station verdicts and refuse shared-CDN pivots (needs Station installed)
grayfox hunt suspicious-domain.example --station --enrich-budget 12

# Drop GreyNoise-flagged background noise, or skip enrichment entirely
grayfox hunt 203.0.113.7 --drop-noise
grayfox hunt 203.0.113.7 --no-enrich

# Bound the expansion
grayfox hunt favicon:116323821 --max 50 --node-cap 100

# Fingerprint one host
grayfox fingerprint 203.0.113.7                         # passive: reads Shodan's scan
grayfox fingerprint suspicious-domain.example --active  # gated: prints a preview only
grayfox fingerprint suspicious-domain.example --active --confirm   # actually connects
```

The banner prints to stderr, so piped output stays clean; silence it with
`GRAYFOX_NO_BANNER=1`.

## MCP server / plugin

`grayfox-mcp` exposes three tools to any
[Model Context Protocol](https://modelcontextprotocol.io) client:

| Tool | What it does |
|---|---|
| `fingerprint(seed, active=False)` | Passive signatures for a host via Shodan; `active=True` connects to the host |
| `hunt(seed, format, max_results, enrich, drop_noise)` | Pivot a seed into a corroborated cluster; `enrich=True` adds Station verdicts and refuses shared-CDN edges |
| `status()` | Which keys resolve (names only, never values) and whether the Station bridge is importable |

```bash
pip install -e ".[mcp]"
grayfox-mcp            # runs over stdio
```

The packaging files in the repo root:

- **`.claude-plugin/plugin.json`** — plugin manifest (name, description, keywords)
  for installing Gray Fox as a Claude Desktop / Cowork plugin.
- **`.mcp.json`** — a portable server template; replace the `<absolute path to>`
  placeholders with your own `.env` locations.
- **[`PLUGIN.md`](PLUGIN.md)** — plugin install notes, including how to point the
  connector at the same Python as Station and Pathfinder.

## Testing

```bash
pip install -e ".[dev]"
python -m pytest        # 95 tests; every network call is faked — no keys or network needed
```

CI runs the suite on Python 3.10–3.12 on every push.

## Roadmap

- [x] Passive fingerprint + gated active mode
- [x] Favicon / JARM / certificate pivots
- [x] Passive-DNS pivot across five sources, with cross-source corroboration
- [x] Rare-nameserver / reverse-NS pivot with a shared-provider denylist
- [x] Graph export (DOT / Mermaid / CSV / Maltego / JSON) and CLI
- [x] MCP server + Station bridge (verdicts, shared-CDN refusal)
- [x] Shared-hosting / bulletproof classification
- [ ] Active TLS / JARM extractor behind the confirmation gate
- [ ] Confirm the Validin endpoint mapping against its API docs
- [ ] Live smoke test as an opt-in CI job using repository secrets

See [CHANGELOG.md](CHANGELOG.md) for the build history.

## Disclaimer

For **authorised, defensive** threat-intelligence and research use only. Gray
Fox is **passive by default**: it reads what Shodan, certificate-transparency
logs and passive-DNS providers have already collected and does not contact the
target. Active fingerprinting connects to the host directly; it is never the
default and does nothing until explicitly confirmed (`--confirm` on the CLI).
Only probe infrastructure you are authorised to touch. A cluster is a set of
leads, not an attribution: verify every node against primary sources before
acting on it.

## License

MIT — see [LICENSE](LICENSE).
