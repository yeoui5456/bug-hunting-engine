"""Sample cache module containing deliberate concurrency & state bugs for demo."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict


def record_cache_hit(key: str, hits: Dict[str, int] = {}) -> Dict[str, int]:
    # Deliberate mutable default argument bug
    hits[key] = hits.get(key, 0) + 1
    return hits


def read_json_cache(cache_path: Path) -> Any:
    # Missing file-existence / JSONDecodeError guard
    return json.loads(cache_path.read_text(encoding="utf-8"))
