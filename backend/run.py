"""Convenience launcher: `python backend/run.py serve` works from any directory."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from phishanalyzer.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
