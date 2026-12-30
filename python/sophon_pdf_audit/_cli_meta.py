"""Shared fail-closed -V/--version handler for all 12 Sophon Python CLI entrypoints."""

from __future__ import annotations

import sys
from typing import Sequence

from . import __version__


def handle_standalone_version_flag(raw_argv: Sequence[str], cli_name: str) -> int | None:
    """Exit 0 with `<cli_name> <version>` only when -V/--version is passed alone; fail closed (2) if combined."""
    if len(raw_argv) == 1 and raw_argv[0] in ("-V", "--version"):
        sys.stdout.write(f"{cli_name} {__version__}\n")
        return 0
    for tok in raw_argv:
        if tok == "--":
            break
        if tok in ("-V", "--version"):
            sys.stderr.write(
                f"{cli_name}: -V/--version cannot be combined with targets or other options.\n"
            )
            return 2
    return None
