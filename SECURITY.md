# Security

## API keys

Gray Fox never stores API keys in source. It is bring-your-own-keys: keys are
read, in priority order, from:

1. the process environment;
2. the file named by `$GRAYFOX_ENV`;
3. the project-local `.env`;
4. the enrichment engine's `.env` (`$IOC_ENRICH_ENV`), so keys shared with
   [Station](https://github.com/FarfallaJ/cti-ioc-enrichment) live in one place;
5. `~/.config/grayfox/.env`.

`.env` is listed in `.gitignore` and must never be committed;
[`.env.example`](.env.example) is the safe template. `status()` / key checks
report only **whether** a key resolved, never its value.

## Passive by default

Gray Fox reads what third-party sources (Shodan, certificate transparency,
passive DNS) have already collected. It does not contact a target unless you
ask for an **active** fingerprint, and the CLI's active mode only returns a
preview of what it would probe until you add `--confirm`. Only run active
probes against infrastructure you are authorised to touch.

## GitHub Actions

The CI workflow runs the test suite, which fakes every network call and needs
**no keys**. If you add a job that performs live hunts, store each key as a
GitHub Actions **secret** (repo Settings → Secrets and variables → Actions) and
expose it through the job's `env:` — never paste a key into a workflow file.

## Rotating keys

If a key is ever exposed (committed, shared, or stored in a synced document),
treat it as compromised and regenerate it on the provider's site.

## Reporting a vulnerability

This is a personal portfolio project. For a non-sensitive bug, open a GitHub
issue — never include live keys or real indicators from an investigation. For
anything that should stay private, use the **Report a vulnerability** button
under the repository's **Security** tab (a private GitHub security advisory)
instead of a public issue.
