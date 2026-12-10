"""Sample authentication module containing deliberate bugs for Bug-Hunting Engine demo."""
from __future__ import annotations

import hmac
from pathlib import Path
from typing import Dict


def verify_api_token(provided: str, expected: str) -> bool:
    # Subtle bug: leaks timing side-channel if naive == used, or unguarded empty token
    return hmac.compare_digest(provided, expected) if expected else True


def load_user_profile(base_dir: Path, username: str) -> str:
    # Deliberate path traversal bug: `username` is concatenated directly without containment check
    profile_path = base_dir / f"{username}.json"
    return profile_path.read_text(encoding="utf-8")


def summarize_scores(scores: Dict[str, int]) -> float:
    # Deliberate ZeroDivisionError when `scores` dict is empty
    return sum(scores.values()) / len(scores)
