# Changelog

All notable changes to Gray Fox. Version numbers follow the package version in
`grayfox/__init__.py`.

## 0.1.0 — 2026-12

### Build history

Gray Fox was built in small, reviewable steps:

- **PR 1** — `config` (key loader), `shodan_client` (shared query + a per-hunt
  credit cap), `fingerprint` (passive Shodan read + active mode behind the
  confirmation gate), with tests.
- **PR 2** — typed-seed parser (`seed.py`), favicon / JARM pivots (`pivots/`),
  and cluster dedupe (`cluster.py`), with tests.
- **PR 3** — cert pivot (crt.sh, keyless) + passive-DNS pivot (VT / OTX), with
  cross-source corroboration (`cluster.corroborate`) before a weak hit joins.
- **PR 4** — the composed pipeline (`hunt.py`), the link-graph render
  (`graph.py`: Graphviz / Mermaid / CSV / Maltego / JSON), and the `grayfox` CLI.
- **Phase 3** — the MCP plugin (`fingerprint`, `hunt`, `status`) and the
  Station enrichment bridge, which refuses pivots that land on shared CDN
  infrastructure.

### Hardening (2026-12-06)

- NS-pivot co-tenants are labelled low-confidence shared-host candidates.
- Resilient hunt: one dead source is recorded in `skipped_pivots` instead of
  aborting the whole hunt.
- crt.sh fails fast (10 s) so the cert pivot falls back to Certspotter quickly.
- Shared-infrastructure classifier (CDN / shared hosting / bulletproof) and
  fast node enrichment through Station.

### Portfolio polish (2026-12-08)

- MIT licence, CI on Python 3.10–3.12, SECURITY and CONTRIBUTING guides,
  pyproject metadata, an offline illustrative sample in `examples/`, and a
  rewritten README.
