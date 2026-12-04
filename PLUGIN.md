# Gray Fox — Cowork / Claude Desktop plugin

Exposes Gray Fox's passive-first infrastructure hunting as MCP tools, alongside
Pathfinder and Station.

## Tools

| tool | what it does |
|------|--------------|
| `fingerprint(seed, active=False)` | Passive signatures (favicon / JARM / cert / NS) for a host, via Shodan — no touch. `active=True` connects to the host (gated). |
| `hunt(seed, format="json", max_results=100, enrich=False, drop_noise=False)` | Pivot a seed (`domain`, `ip`, `url:`, or a signature `favicon:` / `jarm:` / `cert:`) into a corroborated infrastructure cluster. `enrich=True` adds Station verdicts and **refuses edges that land on shared CDN infrastructure**. `drop_noise=True` drops GreyNoise-flagged background noise. `format`: `json` / `dot` / `mermaid` / `csv` / `maltego`. |
| `status()` | Which API keys resolve (names only) and whether the Station bridge is importable. |

## Install

The plugin launches the `grayfox-mcp` console script, so the package must be
installed in the same Python environment your other plugins (Station, Pathfinder)
run in:

```bash
pip install -e ".[mcp]"      # from the repo root, in that environment
```

Keys are read from the shared `.env` (Gray Fox reuses Station's `IOC_ENRICH_ENV`
so there is one source of truth): `SHODAN_API_KEY`, `VT_API_KEY`, `OTX_API_KEY`,
`GREYNOISE_API_KEY`, `VALIDIN_API_KEY`, `HACKERTARGET_API_KEY`. Nothing is copied
out of those files and no key lands in this repo.

## Composing with Station and Pathfinder

`hunt(enrich=True)` calls Station on discovered nodes for verdicts/scores and
uses Station's CDN tagging to refuse pivots on shared Cloudflare / Akamai /
Fastly infrastructure — so a cluster is never attributed to an edge IP that
fronts millions of unrelated sites. Gray Fox already denylists shared
*nameservers* at pivot time; this is the IP-side counterpart.

## Installing as a Claude Desktop connector

The committed `.mcp.json` is a **portable template**. The actual connector (the
`.plugin` you import) launches the server with an absolute Python path, e.g.:

```json
{
  "mcpServers": {
    "grayfox": {
      "command": "C:\\\\Users\\\\<you>\\\\AppData\\\\Local\\\\Programs\\\\Python\\\\Python312\\\\python.exe",
      "args": ["-m", "grayfox.mcp_server"],
      "env": {
        "GRAYFOX_ENV": "F:\\\\Claude_Projects\\\\grayfox\\\\.env",
        "IOC_ENRICH_ENV": "F:\\\\Claude_Projects\\\\cti-ioc-enrichment\\\\.env"
      }
    }
  }
}
```

Install Gray Fox into the **same Python that runs your other connectors** (the
base interpreter, not a venv), so `-m grayfox.mcp_server` resolves:

```bash
<that python>.exe -m pip install -e ".[mcp]"
```

`IOC_ENRICH_ENV` points at Station's `.env`, which already holds the shared keys
(Shodan, VirusTotal, OTX, GreyNoise). Validin / HackerTarget keys, if you have
them, can go in `grayfox/.env` (referenced by `GRAYFOX_ENV`).
