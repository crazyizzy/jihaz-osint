#!/usr/bin/env python3
"""Manual live smoke check for JIHĀZ (real public HTTP endpoints).

Run from the repository root:
    python3 scripts/live_smoke.py
Requires network access; no API keys are used.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from jihaz.config import Config
from jihaz.modules.base import ModuleContext
from jihaz.modules.dnsutil import resolve_values
from jihaz.modules.search import SearchModule
from jihaz.net import HttpClient


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        config = Config(base_dir=Path(td) / "cases", rate_limit=0, max_retries=0, timeout=15)
        http = HttpClient(config)
        ctx = ModuleContext(http=http, config=config)
        answers = resolve_values(http, "example.com", "A")
        print("DoH example.com A:", answers[:3])
        result = SearchModule().timed_run(ctx, "example.com", {"max_results": "3"})
        print("search status:", result.status, "sections:", list(result.sections))
        print("search errors:", result.errors[:2])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
