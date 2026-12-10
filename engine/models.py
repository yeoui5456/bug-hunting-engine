"""Pydantic schemas and immutable JSON serialization helpers."""
from __future__ import annotations

import json
import math
import os
import time
import uuid
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class VerificationStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    HIGH_CONFIDENCE = "HIGH CONFIDENCE"
    POTENTIAL = "POTENTIAL"
    FALSE_POSITIVE = "FALSE POSITIVE"


class RelationType(str, Enum):
    NEW = "NEW"
    EXTENDS = "EXTENDS"
    REFUTES = "REFUTES"
    DUPLICATE = "DUPLICATE"


def sanitize_finite(val: Any) -> Any:
    """Recursively converts NaN/Inf floats into None so json(..., allow_nan=False) never fails."""
    if isinstance(val, float):
        return None if (math.isnan(val) or math.isinf(val)) else val
    if isinstance(val, dict):
        return {str(k): sanitize_finite(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [sanitize_finite(v) for v in val]
    return val


def strict_json_dumps(obj: Any, *, indent: Optional[int] = 2) -> str:
    return json.dumps(sanitize_finite(obj), ensure_ascii=False, indent=indent, allow_nan=False)


def atomic_write_text(path: Path, text: str) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
    tmp.write_text(text, encoding="utf-8")
    try:
        for attempt in range(8):
            try:
                tmp.replace(path)
                return
            except PermissionError:
                if attempt == 7:
                    raise
                time.sleep(0.025 * (attempt + 1))
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def atomic_write_json(path: Path, payload: Any) -> None:
    atomic_write_text(path, strict_json_dumps(payload, indent=2) + "\n")


class RawCandidateFinding(BaseModel):
    """Candidate bug output parsed from a stateless LLM turn."""

    relation: RelationType = RelationType.NEW
    target_bug_id: Optional[str] = None
    title: str
    file_path: str
    symbol: str = "module"
    line_start: int = 1
    line_end: int = 1
    root_cause: str
    trigger_condition: str = ""
    reproduction_scenario: str = ""
    expected_outcome: str = ""
    impact_scope: str = ""
    severity: Severity = Severity.MEDIUM
    verification_status: VerificationStatus = VerificationStatus.POTENTIAL
    recommended_fix: str = ""
    verification_method: str = ""
    relation_note: str = ""
    chain_targets: List[str] = Field(default_factory=list)
    ast_guard_hints: List[str] = Field(default_factory=list)


class ExtensionEntry(BaseModel):
    round_num: int
    tier: str
    relation: RelationType
    note: str
    added_condition: str = ""
    added_impact: str = ""
    updated_severity: Optional[Severity] = None
    updated_status: Optional[VerificationStatus] = None


class BugRecord(BaseModel):
    """Canonical deduplicated bug entry tracked in bugs/ledger.json."""

    bug_id: str
    title: str
    file_path: str
    symbol: str
    line_start: int
    line_end: int
    root_cause: str
    trigger_condition: str
    reproduction_scenario: str
    expected_outcome: str
    impact_scope: str
    severity: Severity
    verification_status: VerificationStatus
    recommended_fix: str
    verification_method: str
    first_seen_round: int
    last_updated_round: int
    seen_in_rounds: List[int] = Field(default_factory=list)
    extensions: List[ExtensionEntry] = Field(default_factory=list)
    chain_links: List[str] = Field(default_factory=list)
    verified_code_excerpt: str = ""
    ast_guard_hints: List[str] = Field(default_factory=list)


class AuditEntry(BaseModel):
    """Tamper-evident record proving stateless single-round LLM isolation."""

    round_num: int
    stage: str
    shard_index: int = 0
    tier: str
    model_id: str
    perspective: str
    session_uuid: str
    source_manifest_sha256: str
    input_md_files: List[str] = Field(default_factory=list)
    history_message_count: int = 0
    cache_prompt: bool = False
    cot_stripped: bool = True
    prompt_chars: int = 0
    output_chars: int = 0
    started_at: str
    finished_at: str
    duration_sec: float
    status: str = "COMPLETED"
    error: Optional[str] = None


class CheckpointState(BaseModel):
    target_root: str
    source_manifest_sha256: str
    completed_rounds: List[int] = Field(default_factory=list)
    current_round: int = 1
    completed_shards_in_current_round: List[int] = Field(default_factory=list)
    visited_windows: List[List[Any]] = Field(default_factory=list)
    final_report_done: bool = False
    updated_at: str = ""


class ProgressState(BaseModel):
    status: str
    stage: str = "IDLE"
    current_round: int
    total_rounds: int = 10
    tier: str = ""
    perspective: str = ""
    shard_done: int = 0
    shard_total: int = 0
    overall_pct: float = 0.0
    round_pct: float = 0.0
    current_action: str = ""
    current_files: List[str] = Field(default_factory=list)
    bugs_total: int = 0
    bugs_by_severity: Dict[str, int] = Field(default_factory=dict)
    duplicates_merged: int = 0
    false_positives: int = 0
    active_session_uuid: str = ""
    started_at: str = ""
    elapsed_sec: float = 0.0
    eta_sec: Optional[float] = None
    updated_at: str = ""
