# Changelog

All notable changes to Gray Fox. Version numbers follow the package version in
`grayfox/__init__.py`.

## Unreleased — 2026-12-11

### Per-source quota budgets

- GreyNoise noise tagging was uncapped: one lookup per IP node (up to 200) on
  every hunt with a GreyNoise key, enrich or not. It now checks at most
  `GRAYFOX_GREYNOISE_NODES` (default 10) nodes, highest risk first, and skips
  nodes Station already classified.
- Station bridge enrichment is tiered: cheap sources on every enriched node,
  VirusTotal / GreyNoise / Shodan / urlscan on the seed and the top
  `GRAYFOX_SCARCE_TOP` (default 3) nodes; `enrich_full=True` restores one full pass.
- Every hunt result carries `quota` (per-source usage line + `skipped_sources`)
  from Station's quota ledger; passive-DNS VT/OTX lookups draw on it too.

## 2026-12-10

### Active fingerprinting, done safely

- `egress.py`: fail-closed VPN egress guard (tunnel adapter up + egress ASN not
  `GRAYFOX_HOME_ASN`, IPv4 lookup via a neutral IP-info service).
- `active.py`: real probes. Chrome-impersonated `GET /` and `/favicon.ico`
  (curl_cffi, IPv4, no redirects, capped bodies), one TLS handshake for the
  cert, opt-in active JARM (pyjarm); rate limiter with jitter and a session cap.
- `fingerprint`: egress checked before the run, tunnel before every probe, full
  check again after; bundle records the vantage point and probes sent.
- MCP `fingerprint` no longer treats the call as confirmation: preview first,
  then `confirm=True` with a single-use `confirm_token`.
- CLI: `--jarm`; exit code 3 when an active run is refused.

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
