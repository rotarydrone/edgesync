#!/usr/bin/env python3

from __future__ import annotations

import sys
from pathlib import Path

# Make the bundled edge_sync package importable regardless of the caller's cwd.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from edge_sync.__main__ import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
