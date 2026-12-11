"""Portable key loader for Gray Fox.

Keys are read from, in priority order:

1. the process environment
2. ``$GRAYFOX_ENV``            (an explicit .env path)
3. ``<repo>/.env``            (the project's own .env)
4. ``$IOC_ENRICH_ENV``        (the enrichment engine's .env — shared Shodan/VT/OTX)
5. ``~/.config/grayfox/.env``

Nothing is ever copied out of those files; Gray Fox reads the shared keys in place
from the enrichment engine's ``.env`` so there is a single source of truth and no
secret lands in this repo.
"""
from __future__ import annotations

import os
from pathlib import Path


def _parse_env_file(path: str) -> dict[str, str]:
    data: dict[str, str] = {}
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return data
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        if key.lower().startswith("export "):
            key = key[len("export "):].strip()
        val = val.strip().strip('"').strip("'")
        if key:
            data[key] = val
    return data


def _candidate_files() -> list[str]:
    """Highest-priority file first."""
    files: list[str] = []
    if os.environ.get("GRAYFOX_ENV"):
        files.append(os.environ["GRAYFOX_ENV"])
    files.append(str(Path.cwd() / ".env"))
    files.append(str(Path(__file__).resolve().parent.parent / ".env"))
    if os.environ.get("IOC_ENRICH_ENV"):
        files.append(os.environ["IOC_ENRICH_ENV"])
    files.append(str(Path.home() / ".config" / "grayfox" / ".env"))
    return files


def _merged() -> dict[str, str]:
    merged: dict[str, str] = {}
    # Merge lowest-priority first so higher-priority files overwrite.
    for path in reversed(_candidate_files()):
        merged.update(_parse_env_file(path))
    return merged


def get(name: str, default: str | None = None) -> str | None:
    """Resolve one key by name. The process environment always wins."""
    env = os.environ.get(name)
    if env:
        return env
    val = _merged().get(name)
    return val if val not in (None, "") else default


def shodan_key() -> str | None:
    return get("SHODAN_API_KEY")


def vt_key() -> str | None:
    return get("VT_API_KEY")


def otx_key() -> str | None:
    return get("OTX_API_KEY")


def greynoise_key() -> str | None:
    return get("GREYNOISE_API_KEY")


def validin_key() -> str | None:
    return get("VALIDIN_API_KEY")


def hackertarget_key() -> str | None:
    return get("HACKERTARGET_API_KEY")


def key_status() -> dict[str, bool]:
    """Which keys resolve, by name only (never values) — for a health check."""
    names = [
        "SHODAN_API_KEY", "VT_API_KEY", "OTX_API_KEY", "GREYNOISE_API_KEY",
        "VALIDIN_API_KEY", "HACKERTARGET_API_KEY",
    ]
    return {n: bool(get(n)) for n in names}


# -- Quota settings (not secrets) --------------------------------------------
def _limit(name: str, default: int) -> int | None:
    raw = (get(name) or "").strip().lower()
    if raw in ("unlimited", "none", "-1"):
        return None
    try:
        return max(0, int(raw)) if raw else default
    except ValueError:
        return default


def greynoise_node_limit() -> int | None:
    """Max GreyNoise node lookups per hunt (``GRAYFOX_GREYNOISE_NODES``, default 10)."""
    return _limit("GRAYFOX_GREYNOISE_NODES", 10)


def scarce_top() -> int:
    """Non-seed nodes that get the scarce sources (``GRAYFOX_SCARCE_TOP``, default 3)."""
    v = _limit("GRAYFOX_SCARCE_TOP", 3)
    return 1000 if v is None else v


# -- Active-probe safety settings (none of these are secrets) ----------------
def _num(name: str, default: float) -> float:
    try:
        return float(get(name) or default)
    except ValueError:
        return default


def active_min_interval() -> float:
    """Seconds between active runs (``GRAYFOX_ACTIVE_MIN_INTERVAL``, default 30)."""
    return _num("GRAYFOX_ACTIVE_MIN_INTERVAL", 30.0)


def active_max_runs() -> int:
    """Active runs allowed per connector session (``GRAYFOX_ACTIVE_MAX``, default 10)."""
    return int(_num("GRAYFOX_ACTIVE_MAX", 10))


def active_status() -> dict:
    """Whether the active-probe safety settings resolve (no values that matter
    for OPSEC are echoed: the home ASN is reported as set / not set)."""
    return {
        "GRAYFOX_HOME_ASN": bool(get("GRAYFOX_HOME_ASN")),
        "GRAYFOX_TUNNEL_IFACES": get("GRAYFOX_TUNNEL_IFACES") or "default",
        "GRAYFOX_ACTIVE_MIN_INTERVAL": active_min_interval(),
        "GRAYFOX_ACTIVE_MAX": active_max_runs(),
    }
