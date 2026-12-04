"""The Gray Fox CLI banner — prints to stderr so it never pollutes piped stdout
(JSON / DOT / CSV stay clean). Suppress with GRAYFOX_NO_BANNER=1; colored only when
stderr is a TTY and NO_COLOR isn't set."""
from __future__ import annotations

import os
import sys

from . import __version__

FOX = r"""
     /\         /\
    /  \.---./  \
    \   o   o   /         G R A Y   F O X
     |    Y    |          ------------------------------------------
     \   '-'   /          passive-first C2 / infrastructure hunter
      '-.___.-'           fingerprint  >  pivot  >  cluster
"""


def banner() -> str:
    return FOX


def print_banner(stream=None) -> None:
    if os.environ.get("GRAYFOX_NO_BANNER"):
        return
    stream = stream or sys.stderr
    art = f"{FOX}        v{__version__}\n"
    try:
        if stream.isatty() and not os.environ.get("NO_COLOR"):
            art = f"\033[38;5;208m{art}\033[0m"
    except Exception:
        pass
    print(art, file=stream)
