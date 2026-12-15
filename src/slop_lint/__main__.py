"""Module entrypoint for `python -m slop_lint`."""

from __future__ import annotations

from slop_lint.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
