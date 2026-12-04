# Gray Fox

Passive-first C2 / infrastructure hunter. Take one seed — a domain, IP, URL, or a
raw signature (favicon hash, JARM, cert) — and surface the rest of an adversary's
infrastructure by pivoting on the fingerprints an operator reuses across hosts.

Part of a bring-your-own-keys toolkit. It reuses the Shodan / VirusTotal / OTX keys
already configured for the enrichment engine; crt.sh pivots are keyless.

## Passive-first

By default, `fingerprint()` reads a host's *existing* Shodan scan and never contacts
the target. Active fingerprinting (connecting to the host directly) is **gated**: it
is never the default, and an active call does nothing until it is explicitly
confirmed — the gate returns a preview of exactly what it would probe first.

## Keys

Keys resolve in priority order: the process environment, `$GRAYFOX_ENV`, the project
`.env`, the enrichment engine's `.env` (`$IOC_ENRICH_ENV`, for shared keys), then
`~/.config/grayfox/.env`. Nothing is copied into this repo; `.env` is gitignored.

Sources: **Shodan** (favicon / JARM / HTTP + passive host reads) and **crt.sh**
(keyless certs) for the strong pivots; **nameserver** pivots (rare-NS clustering,
reverse-NS via Mnemonic); **VirusTotal, OTX, Mnemonic (keyless), Validin, and
HackerTarget (keyless)** for passive DNS, cross-checked before a weak hit joins; and
**GreyNoise** at enrichment time to prune internet-noise nodes. Keyed: Shodan, VT, OTX,
GreyNoise, and optionally Validin / HackerTarget. Keyless: crt.sh, Mnemonic,
HackerTarget, and forward DNS.

## Status

Early build, shipping PR by PR:

- **PR 1** — `config` (key loader), `shodan_client` (shared query + a per-hunt
  credit cap), `fingerprint` (passive Shodan read + active mode behind the
  confirmation gate), with tests.
- **PR 2** — typed-seed parser (`seed.py`), favicon / JARM pivots (`pivots/`), and
  cluster dedupe (`cluster.py`), with tests.
- **PR 3** — cert pivot (crt.sh, keyless) + passive-DNS pivot (VT / OTX), with
  cross-source corroboration (`cluster.corroborate`) before a weak hit joins.
- **PR 4 (this one)** — the composed pipeline (`hunt.py`), the link-graph render
  (`graph.py`: Graphviz / Mermaid / CSV / Maltego / JSON), and the `grayfox` CLI.
- Next — the MCP plugin + the Station enrichment bridge (and the live smoke test).

## Use

```bash
grayfox hunt favicon:116323821 --format mermaid
grayfox hunt evil.example.com --format json
grayfox fingerprint 185.100.87.202        # passive (reads Shodan's scan)
grayfox fingerprint evil.example.com --active   # gated; prints a preview until --confirm
```

## Develop

```bash
pip install -e ".[dev]"
pytest
```
