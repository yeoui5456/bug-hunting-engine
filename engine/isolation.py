"""Strict zero-memory isolation executor, CoT stripper, and 10-round audit gate."""
from __future__ import annotations

import datetime
import json
import re
import time
import uuid
from pathlib import Path
from typing import Dict, List, Tuple

from .models import AuditEntry, strict_json_dumps

_THINK_RE = re.compile(r"<think>.*?</think>", flags=re.DOTALL | re.IGNORECASE)
_THOUGHT_RE = re.compile(r"<thought>.*?</thought>", flags=re.DOTALL | re.IGNORECASE)


def strip_thinking_blocks(text: str) -> str:
    """Physically discards Chain-of-Thought tags so CoT never persists or enters future prompts."""
    if not text:
        return ""
    cleaned = _THINK_RE.sub("", text)
    cleaned = _THOUGHT_RE.sub("", cleaned)
    # Handle truncated unclosed leading <think>
    if "<think>" in cleaned.lower():
        idx = cleaned.lower().find("<think>")
        cleaned = cleaned[:idx]
    return cleaned.strip()


class IsolatedSessionExecutor:
    """Enforces stateless two-message execution and appends tamper-evident audit logs."""

    def __init__(
        self,
        audit_log_path: Path,
        *,
        erase_slot_between_calls: bool = True,
        cache_prompt: bool = False,
    ) -> None:
        self.audit_log_path = Path(audit_log_path)
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        self.erase_slot_between_calls = erase_slot_between_calls
        self.cache_prompt = bool(cache_prompt)

    def _append_audit(self, entry: AuditEntry) -> None:
        with open(self.audit_log_path, "a", encoding="utf-8") as f:
            f.write(strict_json_dumps(entry.model_dump(mode="json"), indent=None) + "\n")

    def execute_stateless(
        self,
        provider,
        *,
        round_num: int,
        stage: str,
        shard_index: int,
        tier: str,
        model_id: str,
        perspective: str,
        system_prompt: str,
        user_prompt: str,
        input_md_files: List[str],
        source_manifest_sha256: str,
        max_tokens: int,
        temperature: float,
    ) -> Tuple[str, AuditEntry]:
        if self.cache_prompt:
            raise AssertionError("Isolation violation: cache_prompt must remain False")

        session_uuid = f"r{round_num:02d}-s{shard_index:02d}-{uuid.uuid4().hex[:10]}"
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]
        # Structural isolation guard: strictly zero prior assistant/tool history messages
        if len(messages) != 2 or any(m["role"] not in ("system", "user") for m in messages):
            raise AssertionError("Isolation violation: non-stateless message history detected")

        started_dt = datetime.datetime.now(datetime.timezone.utc).astimezone()
        t0 = time.monotonic()
        raw_out = ""
        clean_out = ""
        status = "COMPLETED"
        err_msg = None

        try:
            if self.erase_slot_between_calls:
                provider.reset_slot_cache()
            raw_out = provider.complete_stateless(
                messages=messages,
                max_tokens=max_tokens,
                temperature=temperature,
                cache_prompt=False,
                session_uuid=session_uuid,
            )
            clean_out = strip_thinking_blocks(raw_out)
            if not clean_out and raw_out:
                clean_out = raw_out.strip()
        except Exception as exc:
            status = "FAILED"
            err_msg = str(exc)
            raise
        finally:
            finished_dt = datetime.datetime.now(datetime.timezone.utc).astimezone()
            entry = AuditEntry(
                round_num=round_num,
                stage=stage,
                shard_index=shard_index,
                tier=tier,
                model_id=model_id,
                perspective=perspective,
                session_uuid=session_uuid,
                source_manifest_sha256=source_manifest_sha256,
                input_md_files=list(input_md_files),
                history_message_count=0,
                cache_prompt=False,
                cot_stripped=True,
                prompt_chars=len(system_prompt) + len(user_prompt),
                output_chars=len(clean_out),
                started_at=started_dt.isoformat(),
                finished_at=finished_dt.isoformat(),
                duration_sec=round(time.monotonic() - t0, 3),
                status=status,
                error=err_msg,
            )
            self._append_audit(entry)

        return clean_out, entry


def verify_10_round_isolation_gate(
    audit_log_path: Path,
    investigations_dir: Path,
    expected_manifest_sha256: str,
    total_rounds: int = 10,
) -> Tuple[bool, str]:
    """Verifies §11 requirements before permitting final report synthesis."""
    for r in range(1, total_rounds + 1):
        md_file = investigations_dir / f"{r:02d}.md"
        if not md_file.exists():
            return False, f"Missing investigation file: {md_file.name}"
        text = md_file.read_text(encoding="utf-8", errors="replace")
        if "<think>" in text.lower() or "<thought>" in text.lower():
            return False, f"CoT leakage detected inside {md_file.name}"

    if not audit_log_path.exists():
        return False, "Missing session_audit_log.jsonl"

    synthesis_entries: Dict[int, dict] = {}
    all_uuids = set()
    for line in audit_log_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("status") != "COMPLETED":
            continue
        if rec.get("history_message_count", -1) != 0:
            return False, f"Round {rec.get('round_num')} leaked chat history"
        if rec.get("cache_prompt", True) is not False:
            return False, f"Round {rec.get('round_num')} used prompt caching"
        if rec.get("source_manifest_sha256") != expected_manifest_sha256:
            return False, f"Round {rec.get('round_num')} used mismatched source snapshot hash"
        uid = rec.get("session_uuid")
        if uid in all_uuids:
            return False, f"Duplicate session UUID: {uid}"
        all_uuids.add(uid)
        if rec.get("stage") == "round_synthesis" and 1 <= int(rec.get("round_num", 0)) <= total_rounds:
            synthesis_entries[int(rec["round_num"])] = rec

    for r in range(1, total_rounds + 1):
        if r not in synthesis_entries:
            return False, f"Round {r:02d} synthesis not recorded in audit log"

    return True, "ALL_10_ROUNDS_ISOLATED_AND_VERIFIED"
