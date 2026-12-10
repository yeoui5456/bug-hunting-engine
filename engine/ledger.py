"""Canonical BUG-NNN ledger with structural + semantic deduplication and extension tracking."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .models import (
    BugRecord,
    ExtensionEntry,
    RawCandidateFinding,
    RelationType,
    Severity,
    VerificationStatus,
    atomic_write_json,
)

_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
}


def _tokens(text: str) -> set[str]:
    return {t for t in re.findall(r"[A-Za-z0-9_가-힣]{2,}", text.lower())}


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


class BugLedger:
    """Maintains deduplicated bugs/ledger.json across all 10 isolated exploration rounds."""

    def __init__(self, ledger_path: Path) -> None:
        self.ledger_path = Path(ledger_path)
        self.bugs: Dict[str, BugRecord] = {}
        self.duplicates_merged: int = 0
        self.load()

    def load(self) -> None:
        if not self.ledger_path.exists():
            return
        data = json.loads(self.ledger_path.read_text(encoding="utf-8"))
        self.duplicates_merged = int(data.get("duplicates_merged", 0))
        self.bugs = {}
        for row in data.get("bugs", []):
            rec = BugRecord(**row)
            self.bugs[rec.bug_id] = rec

    def save(self) -> None:
        ordered = [self.bugs[k].model_dump(mode="json") for k in sorted(self.bugs)]
        atomic_write_json(
            self.ledger_path,
            {
                "bugs_total": len(ordered),
                "duplicates_merged": self.duplicates_merged,
                "bugs": ordered,
            },
        )

    def _next_bug_id(self) -> str:
        if not self.bugs:
            return "BUG-001"
        max_n = max(int(bid.split("-")[1]) for bid in self.bugs if bid.startswith("BUG-"))
        return f"BUG-{max_n + 1:03d}"

    def _find_matching_bug(self, cand: RawCandidateFinding) -> Optional[BugRecord]:
        if cand.target_bug_id and cand.target_bug_id in self.bugs:
            return self.bugs[cand.target_bug_id]

        cand_path = cand.file_path.replace("\\", "/").lower()
        cand_sym = cand.symbol.strip().lower()
        cand_toks = _tokens(f"{cand.title} {cand.root_cause}")

        best_match: Optional[BugRecord] = None
        best_score = 0.0
        for rec in self.bugs.values():
            if rec.file_path.replace("\\", "/").lower() != cand_path:
                continue
            same_sym = bool(cand_sym and rec.symbol.strip().lower() == cand_sym)
            lines_close = abs(rec.line_start - cand.line_start) <= 15 or (
                rec.line_start <= cand.line_end + 8 and cand.line_start <= rec.line_end + 8
            )
            sim = _jaccard(cand_toks, _tokens(f"{rec.title} {rec.root_cause}"))
            if (same_sym and lines_close) or (lines_close and sim >= 0.40) or (same_sym and sim >= 0.35):
                score = (1.0 if same_sym else 0.0) + (1.0 if lines_close else 0.0) + sim
                if score > best_score:
                    best_score = score
                    best_match = rec
        return best_match

    @staticmethod
    def _has_new_information(existing: BugRecord, cand: RawCandidateFinding) -> bool:
        if cand.relation == RelationType.EXTENDS:
            return True
        if _SEVERITY_RANK[cand.severity] > _SEVERITY_RANK[existing.severity]:
            return True
        new_cond = bool(cand.trigger_condition and _jaccard(_tokens(cand.trigger_condition), _tokens(existing.trigger_condition)) < 0.65)
        new_cause = bool(cand.root_cause and _jaccard(_tokens(cand.root_cause), _tokens(existing.root_cause)) < 0.55)
        new_chain = any(ct not in existing.chain_links for ct in cand.chain_targets)
        return new_cond or new_cause or new_chain

    def apply_finding(
        self,
        cand: RawCandidateFinding,
        *,
        round_num: int,
        tier: str,
        excerpt: str,
    ) -> Tuple[str, RelationType]:
        """Registers NEW finding, merges DUPLICATE, or records EXTENDS / REFUTES onto canonical BUG-NNN."""
        matched = self._find_matching_bug(cand)

        if cand.relation == RelationType.REFUTES and matched is not None:
            matched.last_updated_round = round_num
            if round_num not in matched.seen_in_rounds:
                matched.seen_in_rounds.append(round_num)
            if matched.verification_status == VerificationStatus.FALSE_POSITIVE:
                return matched.bug_id, RelationType.DUPLICATE
            matched.verification_status = VerificationStatus.FALSE_POSITIVE
            matched.extensions.append(
                ExtensionEntry(
                    round_num=round_num,
                    tier=tier,
                    relation=RelationType.REFUTES,
                    note=cand.relation_note or cand.root_cause,
                    updated_status=VerificationStatus.FALSE_POSITIVE,
                )
            )
            return matched.bug_id, RelationType.REFUTES

        if matched is not None:
            if round_num not in matched.seen_in_rounds:
                matched.seen_in_rounds.append(round_num)
            matched.last_updated_round = round_num

            for ct in cand.chain_targets:
                if ct and ct != matched.bug_id and ct not in matched.chain_links:
                    matched.chain_links.append(ct)

            if self._has_new_information(matched, cand):
                new_sev = (
                    cand.severity
                    if _SEVERITY_RANK[cand.severity] > _SEVERITY_RANK[matched.severity]
                    else None
                )
                if new_sev is not None:
                    matched.severity = new_sev
                if matched.verification_status == VerificationStatus.POTENTIAL and cand.verification_status in (
                    VerificationStatus.HIGH_CONFIDENCE,
                    VerificationStatus.CONFIRMED,
                ):
                    matched.verification_status = cand.verification_status
                matched.extensions.append(
                    ExtensionEntry(
                        round_num=round_num,
                        tier=tier,
                        relation=RelationType.EXTENDS,
                        note=cand.relation_note or cand.root_cause,
                        added_condition=cand.trigger_condition,
                        added_impact=cand.impact_scope,
                        updated_severity=new_sev,
                        updated_status=cand.verification_status,
                    )
                )
                return matched.bug_id, RelationType.EXTENDS

            self.duplicates_merged += 1
            return matched.bug_id, RelationType.DUPLICATE

        # Register canonical NEW bug
        bid = self._next_bug_id()
        rec = BugRecord(
            bug_id=bid,
            title=cand.title,
            file_path=cand.file_path,
            symbol=cand.symbol,
            line_start=cand.line_start,
            line_end=cand.line_end,
            root_cause=cand.root_cause,
            trigger_condition=cand.trigger_condition or "See reproduction scenario",
            reproduction_scenario=cand.reproduction_scenario or f"Inspect {cand.file_path}:{cand.line_start}",
            expected_outcome=cand.expected_outcome or "Unhandled runtime error or incorrect state transition",
            impact_scope=cand.impact_scope or cand.file_path,
            severity=cand.severity,
            verification_status=cand.verification_status,
            recommended_fix=cand.recommended_fix or "Add explicit validation/guard and unit test coverage.",
            verification_method=cand.verification_method or "Targeted unit test + static verification",
            first_seen_round=round_num,
            last_updated_round=round_num,
            seen_in_rounds=[round_num],
            extensions=[],
            chain_links=[c for c in cand.chain_targets if c and c != bid],
            verified_code_excerpt=excerpt,
            ast_guard_hints=list(cand.ast_guard_hints),
        )
        self.bugs[bid] = rec
        return bid, RelationType.NEW

    def summary_stats(self) -> Dict[str, object]:
        by_sev = {s.value: 0 for s in Severity}
        false_pos = 0
        for b in self.bugs.values():
            by_sev[b.severity.value] += 1
            if b.verification_status == VerificationStatus.FALSE_POSITIVE:
                false_pos += 1
        return {
            "bugs_total": len(self.bugs),
            "active_bugs": len(self.bugs) - false_pos,
            "bugs_by_severity": by_sev,
            "duplicates_merged": self.duplicates_merged,
            "false_positives": false_pos,
        }
