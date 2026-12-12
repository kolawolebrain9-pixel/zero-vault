"""Module entrypoint allowing ``python -m zero_vault ...``."""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
