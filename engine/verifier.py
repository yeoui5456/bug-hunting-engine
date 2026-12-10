"""Deterministic candidate JSON parser and source-line hallucination verifier."""
from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .models import RawCandidateFinding, RelationType, Severity, VerificationStatus

_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*([\[{].*?[\]}])\s*```", flags=re.DOTALL | re.IGNORECASE)


def parse_candidates_from_llm(raw_text: str) -> List[RawCandidateFinding]:
    """Extracts JSON candidate list cleanly from model output; falls back safely on malformed wrappers."""
    if not raw_text:
        return []

    json_str: Optional[str] = None
    m = _JSON_BLOCK_RE.search(raw_text)
    if m:
        json_str = m.group(1).strip()
    else:
        s_idx = raw_text.find("[")
        e_idx = raw_text.rfind("]")
        if s_idx != -1 and e_idx > s_idx:
            json_str = raw_text[s_idx : e_idx + 1]

    if not json_str:
        return []

    try:
        parsed = json.loads(json_str)
    except Exception:
        return []

    items = parsed.get("findings", []) if isinstance(parsed, dict) else parsed
    if not isinstance(items, list):
        return []

    out: List[RawCandidateFinding] = []
    for row in items:
        if not isinstance(row, dict):
            continue
        norm: Dict[str, Any] = dict(row)
        # Normalize enum spellings leniently
        sev = str(norm.get("severity") or "MEDIUM").upper().strip()
        if sev not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            sev = "MEDIUM"
        norm["severity"] = Severity(sev)

        rel = str(norm.get("relation") or "NEW").upper().strip()
        if rel not in ("NEW", "EXTENDS", "REFUTES", "DUPLICATE"):
            rel = "NEW"
        norm["relation"] = RelationType(rel)

        vs = str(norm.get("verification_status") or "POTENTIAL").upper().strip().replace("_", " ")
        if vs not in ("CONFIRMED", "HIGH CONFIDENCE", "POTENTIAL", "FALSE POSITIVE"):
            vs = "POTENTIAL"
        norm["verification_status"] = VerificationStatus(vs)

        try:
            ls = max(1, int(norm.get("line_start") or 1))
            le = max(ls, int(norm.get("line_end") or ls))
            norm["line_start"] = ls
            norm["line_end"] = le
            out.append(RawCandidateFinding(**norm))
        except Exception:
            continue
    return out


def _find_enclosing_scope(
    raw_text: str,
    file_path: str,
    line_start: int,
    line_end: int,
    total_lines: int,
    *,
    max_scope_lines: int = 75,
) -> Tuple[int, int, List[str]]:
    """
    Finds the enclosing AST Function/AsyncFunction/Class bounds and performs deterministic
    guard inspection (`try/except`, `.exists()`, `return`, non-trivial handlers) so guards
    immediately above or below the cited lines are never missed.
    """
    scope_s = max(1, line_start - 12)
    scope_e = min(total_lines, line_end + 18)
    guard_hints: List[str] = []

    if file_path.lower().endswith(".py"):
        try:
            tree = ast.parse(raw_text, filename=file_path)
            best_node: Optional[ast.AST] = None
            best_span = 10 ** 9
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    ns = getattr(node, "lineno", 1)
                    ne = getattr(node, "end_lineno", ns)
                    if ns <= line_start and ne >= line_end and (ne - ns) < best_span:
                        best_node = node
                        best_span = ne - ns
            if best_node is not None:
                ns = getattr(best_node, "lineno", scope_s)
                ne = getattr(best_node, "end_lineno", scope_e)
                if (ne - ns + 1) <= max_scope_lines:
                    scope_s, scope_e = ns, ne
                else:
                    # Anchor around cited range within enclosing function up to max_scope_lines
                    half = max_scope_lines // 2
                    scope_s = max(ns, line_start - 20)
                    scope_e = min(ne, max(line_end + half, scope_s + max_scope_lines - 1))

                # Inspect enclosing AST nodes for common deterministic guards
                for sub in ast.walk(best_node):
                    if isinstance(sub, ast.Try):
                        ts = getattr(sub, "lineno", 0)
                        te = getattr(sub, "end_lineno", ts)
                        if ts <= line_start and te >= line_start and sub.handlers:
                            non_pass = any(
                                not (len(h.body) == 1 and isinstance(h.body[0], ast.Pass))
                                for h in sub.handlers
                            )
                            if non_pass:
                                guard_hints.append(f"AST_GUARD: enclosing try/except handler at L{ts}~L{te}")
                            else:
                                guard_hints.append(f"AST_NOTE: silent try/except pass at L{ts}~L{te}")
                        if sub.finalbody:
                            guard_hints.append(f"AST_GUARD: try/finally cleanup block at L{ts}~L{te}")
                    elif isinstance(sub, ast.Return):
                        rs = getattr(sub, "lineno", 0)
                        if rs >= line_start:
                            guard_hints.append(f"AST_GUARD: return statement present at L{rs}")
        except SyntaxError:
            pass

    lines = raw_text.splitlines()
    scope_slice = "\n".join(lines[max(0, scope_s - 1) : min(total_lines, scope_e)])
    if ".exists()" in scope_slice or ".is_file()" in scope_slice or ".is_dir()" in scope_slice:
        guard_hints.append(f"AST_GUARD: path existence guard (.exists/.is_file/.is_dir) in L{scope_s}~L{scope_e}")
    if "is None" in scope_slice or "is not None" in scope_slice:
        guard_hints.append(f"AST_GUARD: None-check guard inside L{scope_s}~L{scope_e}")

    # Deduplicate hints cleanly while keeping order
    guard_hints = list(dict.fromkeys(guard_hints))
    return scope_s, scope_e, guard_hints


def extract_full_scope_window(snapshot_dir: Path, file_path: str, line_start: int, line_end: int) -> Tuple[str, List[str]]:
    """Extracts full enclosing scope excerpt + deterministic AST guard hints for refutation audit."""
    fp = snapshot_dir / file_path
    if not fp.is_file():
        return "", []
    raw_text = fp.read_text(encoding="utf-8", errors="replace")
    lines = raw_text.splitlines()
    if not lines:
        return "", []
    ls = max(1, min(len(lines), line_start))
    le = max(ls, min(len(lines), line_end))
    scope_s, scope_e, hints = _find_enclosing_scope(raw_text, file_path, ls, le, len(lines), max_scope_lines=90)
    excerpt = "\n".join(f"{i}: {lines[i - 1]}" for i in range(scope_s, scope_e + 1))
    return excerpt, hints


def verify_candidate_against_snapshot(
    cand: RawCandidateFinding,
    snapshot_dir: Path,
    known_rel_paths: List[str],
) -> Tuple[bool, str, RawCandidateFinding]:
    """
    Verifies that the cited file_path and line range genuinely exist in the immutable snapshot,
    extracting the full enclosing scope excerpt and AST guard hints to reduce hallucinations
    and mid-function cutoff false positives.
    """
    raw_path = cand.file_path.replace("\\", "/").strip().lstrip("./")
    resolved_rel: Optional[str] = None
    if (snapshot_dir / raw_path).is_file():
        resolved_rel = raw_path
    else:
        # Try suffix matching (models sometimes emit basename or partial path)
        suffix_hits = [p for p in known_rel_paths if p.endswith("/" + raw_path) or p == raw_path]
        if len(suffix_hits) == 1:
            resolved_rel = suffix_hits[0]

    if not resolved_rel:
        # Refutations targeting an existing BUG-NNN may not need a new file match if target_bug_id is set
        if cand.relation == RelationType.REFUTES and cand.target_bug_id:
            return True, "", cand
        return False, "", cand

    fp = snapshot_dir / resolved_rel
    raw_text = fp.read_text(encoding="utf-8", errors="replace")
    lines = raw_text.splitlines()
    if not lines or cand.line_start > len(lines):
        return False, "", cand

    end = min(len(lines), max(cand.line_start, cand.line_end))
    ctx_start, ctx_end, guard_hints = _find_enclosing_scope(
        raw_text, resolved_rel, cand.line_start, end, len(lines), max_scope_lines=65
    )
    excerpt = "\n".join(f"{i}: {lines[i - 1]}" for i in range(ctx_start, ctx_end + 1))

    updated = cand.model_copy(
        update={
            "file_path": resolved_rel,
            "line_end": end,
            "ast_guard_hints": guard_hints,
        }
    )

    # Downgrade speculative CONFIRMED/HIGH CONFIDENCE when symbol isn't near lines OR deterministic guard contradicts claim
    sym_tokens = [t for t in re.split(r"[^A-Za-z0-9_]+", cand.symbol) if len(t) >= 3]
    full_window = "\n".join(lines[max(0, cand.line_start - 15) : min(len(lines), end + 15)])
    symbol_seen = not sym_tokens or any(tok in full_window for tok in sym_tokens)

    cause_low = f"{cand.title} {cand.root_cause}".lower()
    guard_conflict = False
    if cand.relation != RelationType.REFUTES and guard_hints:
        if ("try" in cause_low or "예외" in cause_low or "unhandled" in cause_low) and any(
            "enclosing try/except" in h for h in guard_hints
        ):
            guard_conflict = True
        elif ("return" in cause_low or "반환값 누락" in cause_low) and any(
            "return statement present" in h for h in guard_hints
        ):
            guard_conflict = True
        elif ("filenotfound" in cause_low or "존재" in cause_low) and any(
            "path existence guard" in h for h in guard_hints
        ):
            guard_conflict = True

    if (not symbol_seen or guard_conflict) and updated.verification_status in (
        VerificationStatus.CONFIRMED,
        VerificationStatus.HIGH_CONFIDENCE,
    ):
        updated = updated.model_copy(update={"verification_status": VerificationStatus.POTENTIAL})

    return True, excerpt, updated
