"""Allow running ``python -m openspec_guard`` as an alias for ``openspec-guard``."""

from .guard import main

if __name__ == "__main__":
    raise SystemExit(main())
