# Contributing

Thanks for your interest. Gray Fox is an open, bring-your-own-keys,
passive-first infrastructure hunter.

## Setup

```bash
pip install -e ".[dev]"
python -m pytest        # every network call is faked — no keys or network required
```

## Adding a new pivot

Each pivot lives in `grayfox/pivots/` and turns one signature or indicator into
a list of **hits**: `{"indicator", "kind", "pivot", "confidence", "source"}`.

1. Create `grayfox/pivots/<name>.py`. Take any HTTP / Shodan client as an
   injectable argument so the pivot can be tested offline.
2. Export it from `grayfox/pivots/__init__.py` and wire it into
   `grayfox/hunt.py` behind the `_safe()` wrapper, so a dead source is recorded
   in `skipped_pivots` instead of aborting the hunt.
3. Weak, many-to-many pivots (passive DNS, shared nameservers) should emit
   `confidence: "low"` and, where it makes sense, go through
   `cluster.corroborate()` before they join a cluster.
4. If it needs a key, add a getter in `grayfox/config.py` and a line in
   `.env.example`.
5. Add a test with faked responses under `tests/`.

## Rules

- **Never commit API keys.** Keys come from the environment or a gitignored
  `.env`. See [SECURITY.md](SECURITY.md).
- **Stay passive by default.** Anything that touches a target goes behind the
  active-probe confirmation gate in `fingerprint.py`.
- Keep pivots resilient: network/parse failures should return no hits (or be
  recorded as skipped), never crash a hunt.
- Run `python -m pytest` before opening a PR.
