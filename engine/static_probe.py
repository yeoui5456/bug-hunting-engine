"""Static AST symbol indexer, oxlint pre-probe, and bounded Shard packer."""
from __future__ import annotations

import ast
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclass
class SourceFileSummary:
    rel_path: str
    size_bytes: int
    line_count: int
    risk_score: int = 0
    symbols: List[str] = field(default_factory=list)
    risk_signals: List[str] = field(default_factory=list)


@dataclass
class SourceShard:
    shard_index: int
    domain_hint: str
    files: List[str]
    rendered_text: str
    char_count: int
    window_keys: List[Tuple[str, int]] = field(default_factory=list)


def _hidden_startupinfo() -> Optional[Any]:
    if os.name != "nt":
        return None
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
    return si


def index_python_file(rel_path: str, path: Path) -> SourceFileSummary:
    raw = path.read_text(encoding="utf-8", errors="replace")
    lines = raw.splitlines()
    summary = SourceFileSummary(rel_path=rel_path, size_bytes=len(raw.encode("utf-8")), line_count=len(lines))

    risk = 0
    signals: List[str] = []
    try:
        tree = ast.parse(raw, filename=rel_path)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                summary.symbols.append(f"{node.name}@L{node.lineno}")
            if isinstance(node, ast.ExceptHandler):
                if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    risk += 3
                    signals.append(f"silent_except@L{node.lineno}")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr in ("urlopen", "Popen", "run", "execute", "loads", "connect"):
                    risk += 2
                    if len(signals) < 6:
                        signals.append(f"{attr}@L{node.lineno}")
            elif isinstance(node, ast.AsyncFunctionDef):
                risk += 1
    except SyntaxError as exc:
        risk += 10
        signals.append(f"syntax_error@L{exc.lineno or 0}")

    if any(k in rel_path.lower() for k in ("broker", "toss", "kis", "route", "server", "scheduler", "engine", "storage")):
        risk += 4
    summary.risk_score = risk
    summary.risk_signals = signals
    return summary


def run_oxlint_probe(snapshot_dir: Path, oxlint_bin: Optional[Path]) -> str:
    if not oxlint_bin or not oxlint_bin.exists():
        return ""
    js_dirs = [p for p in snapshot_dir.iterdir() if p.is_dir()]
    if not js_dirs:
        return ""
    cmd = [
        str(oxlint_bin),
        "-A", "no-unused-vars",
        str(snapshot_dir),
        "--ignore-pattern", "**/es-hangul.js",
        "--ignore-pattern", "**/node_modules/**",
    ]
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            stdin=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            startupinfo=_hidden_startupinfo(),
        )
        out = (res.stdout or "").strip()
        return out[:3000]
    except Exception:
        return ""


def analyze_snapshot(snapshot_dir: Path, rel_files: List[str], oxlint_bin: Optional[Path] = None) -> Dict[str, Any]:
    summaries: List[SourceFileSummary] = []
    for rel in rel_files:
        fp = snapshot_dir / rel
        if fp.suffix.lower() == ".py":
            summaries.append(index_python_file(rel, fp))
        else:
            raw = fp.read_text(encoding="utf-8", errors="replace")
            risk = 3 if ".innerHTML" in raw or "fetch(" in raw else 1
            summaries.append(
                SourceFileSummary(
                    rel_path=rel,
                    size_bytes=len(raw.encode("utf-8")),
                    line_count=len(raw.splitlines()),
                    risk_score=risk,
                    risk_signals=["dom_innerHTML"] if ".innerHTML" in raw else [],
                )
            )
    summaries.sort(key=lambda s: (-s.risk_score, s.rel_path))
    ox_out = run_oxlint_probe(snapshot_dir, oxlint_bin)
    return {
        "file_count": len(summaries),
        "summaries": summaries,
        "oxlint_summary": ox_out,
    }


def _extract_code_windows(fp: Path, window_lines: int = 180, max_windows: int = 4) -> List[Tuple[int, str]]:
    """
    Splits source files into AST-aligned, numbered sliding windows so functions after
    line 220 are systematically covered without cutting mid-function guards.
    Returns list of (window_index, numbered_excerpt).
    """
    raw = fp.read_text(encoding="utf-8", errors="replace")
    lines = raw.splitlines()
    total = len(lines)
    if total == 0:
        return [(0, "")]
    if total <= window_lines + 30:
        return [(0, "\n".join(f"{i+1}: {line}" for i, line in enumerate(lines)))]

    split_points: List[int] = [1]
    if fp.suffix.lower() == ".py":
        try:
            tree = ast.parse(raw, filename=fp.name)
            top_nodes = [
                n for n in tree.body
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            ]
            # Snap window breaks cleanly to top-level AST boundaries
            next_target = window_lines + 1
            for node in top_nodes:
                if node.lineno >= next_target:
                    split_points.append(node.lineno)
                    next_target = node.lineno + window_lines
        except SyntaxError:
            pass

    if len(split_points) == 1:
        pos = window_lines + 1
        while pos <= total - 20 and len(split_points) < max_windows:
            split_points.append(pos)
            pos += max(80, window_lines - 15)

    split_points = split_points[:max_windows]
    windows: List[Tuple[int, str]] = []
    for idx, start_line in enumerate(split_points):
        end_line = (
            min(total, split_points[idx + 1] + 8)
            if idx + 1 < len(split_points)
            else min(total, start_line + window_lines + 40)
        )
        numbered = "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(start_line, end_line + 1))
        if end_line < total:
            numbered += f"\n... [window {idx} L{start_line}~L{end_line} / total {total} lines]"
        windows.append((idx, numbered))
    return windows


def build_source_shards(
    snapshot_dir: Path,
    summaries: List[SourceFileSummary],
    *,
    max_chars_per_shard: int,
    max_shards: int,
    rotation_offset: int = 0,
    prioritize_files: Optional[List[str]] = None,
    visited_windows: Optional[Set[Tuple[str, int]]] = None,
) -> List[SourceShard]:
    """Packs AST-aligned code windows into bounded shards, prioritizing unvisited windows first."""
    priority_set = set(prioritize_files or [])
    visited = visited_windows or set()

    # Build candidate (file_summary, win_idx, snippet, is_visited, is_priority) tasks
    tasks: List[Tuple[int, int, int, str, SourceFileSummary, int, str]] = []
    ordered_files = sorted(
        summaries,
        key=lambda s: (-s.risk_score, s.rel_path),
    )
    if rotation_offset > 0 and len(ordered_files) > 3:
        shift = (rotation_offset * 11) % len(ordered_files)
        ordered_files = ordered_files[shift:] + ordered_files[:shift]

    for item in ordered_files:
        fp = snapshot_dir / item.rel_path
        win_len = 200 if item.risk_score >= 4 else 150
        windows = _extract_code_windows(fp, window_lines=win_len, max_windows=4)
        for w_idx, numbered in windows:
            seen_flag = 1 if (item.rel_path, w_idx) in visited else 0
            prio_flag = 0 if item.rel_path in priority_set else 1
            # Prioritize: (unvisited first -> known bug files in later rounds -> higher risk)
            tasks.append((seen_flag, prio_flag, -item.risk_score, item.rel_path, item, w_idx, numbered))

    tasks.sort(key=lambda t: (t[0], t[1], t[2], t[5], t[3]))

    shards: List[SourceShard] = []
    cur_chunks: List[str] = []
    cur_files: List[str] = []
    cur_win_keys: List[Tuple[str, int]] = []
    cur_chars = 0

    for _, _, _, _, item, w_idx, numbered in tasks:
        fp = snapshot_dir / item.rel_path
        chunk = (
            f"### FILE: {item.rel_path} [win={w_idx}] "
            f"(lines={item.line_count}, risk={item.risk_score}, signals={item.risk_signals})\n"
            f"```\n{numbered}\n```\n"
        )
        if len(chunk) > max_chars_per_shard:
            # Trim along complete lines cleanly instead of mid-identifier
            lines_c = chunk.splitlines()
            kept: List[str] = []
            acc = 0
            for ln in lines_c:
                if acc + len(ln) + 1 > max_chars_per_shard - 60:
                    break
                kept.append(ln)
                acc += len(ln) + 1
            chunk = "\n".join(kept) + "\n... [window clipped at line boundary]\n```\n"

        if cur_chunks and (cur_chars + len(chunk) > max_chars_per_shard):
            domain = cur_files[0].split("/")[0] if "/" in cur_files[0] else "root"
            shards.append(
                SourceShard(
                    shard_index=len(shards) + 1,
                    domain_hint=domain,
                    files=list(dict.fromkeys(cur_files)),
                    rendered_text="\n".join(cur_chunks),
                    char_count=cur_chars,
                    window_keys=list(cur_win_keys),
                )
            )
            if len(shards) >= max_shards:
                return shards
            cur_chunks = []
            cur_files = []
            cur_win_keys = []
            cur_chars = 0

        cur_chunks.append(chunk)
        cur_files.append(item.rel_path)
        cur_win_keys.append((item.rel_path, w_idx))
        cur_chars += len(chunk)

    if cur_chunks and len(shards) < max_shards:
        domain = cur_files[0].split("/")[0] if "/" in cur_files[0] else "root"
        shards.append(
            SourceShard(
                shard_index=len(shards) + 1,
                domain_hint=domain,
                files=list(dict.fromkeys(cur_files)),
                rendered_text="\n".join(cur_chunks),
                char_count=cur_chars,
                window_keys=list(cur_win_keys),
            )
        )
    return shards
