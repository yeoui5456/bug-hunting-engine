# -*- coding: utf-8 -*-
"""
Autonomous Deep Bug Hunting Engine — Dedicated Standalone Web Console (Port 7400)
=================================================================================
Features:
  - Interactive File & Directory Tree selector (confined to configured workspace root)
  - 3-Tier Local Engine orchestration controls (Start / Stop / Resume / Report-Only)
  - Real-time 10-Round Zero-Memory Isolation audit monitor & live log tail
  - Canonical BUG-NNN Ledger explorer & sanitized Markdown Viewer (01.md..10.md, final_report.md)
"""
from __future__ import annotations

import asyncio
import datetime
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from engine.ledger import BugLedger
from engine.models import strict_json_dumps, atomic_write_json
from engine.providers import load_env_file, resolve_llama_server_binary
from engine.reporter import (
    extract_target_root_from_markdown,
    list_all_project_reports,
    list_report_versions,
    migrate_legacy_v1_report,
    resolve_project_display_name,
    resolve_project_slug,
)

STATIC_DIR = BASE_DIR / "static"
CONFIG_DIR = BASE_DIR / "config"
INVESTIGATIONS_DIR = BASE_DIR / "investigations"
REPORTS_DIR = BASE_DIR / "reports"
STATE_DIR = BASE_DIR / "state"
LOG_DIR = STATE_DIR / "logs"
BUGS_DIR = BASE_DIR / "bugs"
for _d in (STATIC_DIR, CONFIG_DIR, INVESTIGATIONS_DIR, REPORTS_DIR, LOG_DIR, BUGS_DIR):
    _d.mkdir(parents=True, exist_ok=True)
load_env_file(BASE_DIR / ".env")

ALLOWED_WORKSPACE_ROOT = Path(os.environ.get("BUGHUNTER_WORKSPACE_ROOT") or BASE_DIR.parent).resolve()
CONSOLE_LOG_FILE = LOG_DIR / "console_run.log"
ACTIVE_SELECTION_FILE = CONFIG_DIR / "active_selection.json"

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)

_PROC_LOCK = threading.Lock()
_ACTIVE_PROC: Optional[subprocess.Popen] = None
_ACTIVE_LOG_HANDLE: Optional[Any] = None

_REPORT_NAME_RE = re.compile(r"^(?:(0[1-9]|10)\.md|(?:[a-z0-9_-]{1,64}/)?final_report(?:_v\d+)?\.md)$")

_PRESET_TARGETS = [
    {"id": "sample", "label": "Sample Buggy Repo (Demo)", "path": str((BASE_DIR / "examples" / "sample_buggy_repo").resolve())},
    {"id": "self", "label": "Bug-Hunting Engine (Self Audit)", "path": str(BASE_DIR.resolve())},
]


def _win_popen_kwargs(*, new_group: bool = False) -> Dict[str, Any]:
    if os.name != "nt":
        return {}
    flags = CREATE_NO_WINDOW | (CREATE_NEW_PROCESS_GROUP if new_group else 0)
    return {"creationflags": flags, "startupinfo": _hidden_startupinfo()}


def _terminate_pid(pid: int) -> None:
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            **_win_popen_kwargs(),
        )
    else:
        os.kill(int(pid), signal.SIGTERM)


def _headless_python(exe_path: Path) -> str:
    if os.name == "nt":
        pyw = exe_path.with_name("pythonw.exe")
        if pyw.is_file():
            return str(pyw)
    return str(exe_path)


def _hidden_startupinfo() -> Optional[Any]:
    if os.name != "nt":
        return None
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
    return si


def strict_json_response(payload: Any, status_code: int = 200) -> Response:
    return Response(
        content=strict_json_dumps(payload, indent=None),
        media_type="application/json; charset=utf-8",
        status_code=status_code,
    )


def _load_json_safe(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return default


def _load_engine_config() -> Dict[str, Any]:
    return _load_json_safe(CONFIG_DIR / "engine_config.json", {})


def _load_rounds_spec() -> Dict[str, Any]:
    return _load_json_safe(CONFIG_DIR / "rounds_spec.json", {"rounds": []})


def _resolve_safe_workspace_path(raw_path: Optional[str]) -> Optional[Path]:
    if not raw_path or not str(raw_path).strip():
        return None
    try:
        p = Path(str(raw_path).strip())
        if not p.is_absolute():
            p = BASE_DIR / p
        cand = p.resolve()
    except Exception:
        return None
    if cand == ALLOWED_WORKSPACE_ROOT or cand.is_relative_to(ALLOWED_WORKSPACE_ROOT):
        return cand
    return None


def _check_port(port: int, host: str = "127.0.0.1") -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.25)
    try:
        return s.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        s.close()


def _find_listening_pids(port: int) -> List[int]:
    try:
        import psutil
        pids: List[int] = []
        for conn in psutil.net_connections(kind="tcp"):
            if conn.laddr and conn.laddr.port == port and conn.status == "LISTEN" and conn.pid:
                pids.append(int(conn.pid))
        return list(dict.fromkeys(pids))
    except Exception:
        return []


def _scan_dir_children(path: Path) -> List[Dict[str, Any]]:
    dirs: List[Dict[str, Any]] = []
    if not path.is_dir():
        return dirs
    for item in sorted(path.iterdir(), key=lambda p: p.name.lower()):
        if item.is_dir():
            dirs.append({"name": item.name, "path": str(item)})
    return dirs


def _build_file_tree(
    root: Path,
    *,
    show_excluded: bool = False,
    max_depth: int = 5,
    exts: Optional[set[str]] = None,
    exclude_dirs: Optional[set[str]] = None,
    exclude_files: Optional[set[str]] = None,
    default_subdirs: Optional[set[str]] = None,
) -> Dict[str, Any]:
    excl_d = exclude_dirs or set()
    excl_f = exclude_files or set()
    allowed_exts = exts or {".py", ".js", ".ts", ".html"}
    def_subs = default_subdirs or set()
    has_known_subdirs = bool(def_subs) and any((root / s).is_dir() for s in def_subs)

    total_files = 0
    total_bytes = 0

    def _walk(node_path: Path, depth: int, in_default_branch: bool) -> Optional[Dict[str, Any]]:
        nonlocal total_files, total_bytes
        rel = "." if node_path == root else node_path.relative_to(root).as_posix()
        is_excl = node_path.name in excl_d

        if node_path.is_file():
            if node_path.name in excl_f and not show_excluded:
                return None
            if node_path.suffix.lower() not in allowed_exts and node_path.name not in ("requirements.txt", "pyproject.toml"):
                return None
            sz = node_path.stat().st_size
            total_files += 1
            total_bytes += sz
            checked = in_default_branch or (depth == 1)
            return {
                "name": node_path.name,
                "rel_path": rel,
                "type": "file",
                "ext": node_path.suffix.lower(),
                "size_bytes": sz,
                "excluded": node_path.name in excl_f,
                "checked": checked,
            }

        if is_excl and not show_excluded:
            return None

        children: List[Dict[str, Any]] = []
        if depth < max_depth:
            try:
                entries = sorted(node_path.iterdir(), key=lambda p: (0 if p.is_dir() else 1, p.name.lower()))
            except OSError:
                entries = []
            for entry in entries[:250]:
                next_default = in_default_branch
                if depth == 0:
                    next_default = (entry.name in def_subs) if has_known_subdirs else (entry.name not in excl_d)
                child_node = _walk(entry, depth + 1, next_default)
                if child_node is not None:
                    children.append(child_node)

        if depth > 0 and not children and not is_excl:
            # Skip empty directories that contain zero code files
            return None

        return {
            "name": node_path.name if depth > 0 else root.name,
            "rel_path": rel,
            "type": "dir",
            "excluded": is_excl,
            "checked": any(c.get("checked") for c in children) if children else in_default_branch,
            "children": children,
        }

    tree = _walk(root, 0, not has_known_subdirs)
    return {
        "root": str(root),
        "tree": tree,
        "total_matching_files": total_files,
        "total_bytes": total_bytes,
    }


def _parse_audit_metadata(md_text: str) -> Dict[str, Any]:
    if "<!-- AUDIT_METADATA" not in md_text:
        return {}
    try:
        raw = md_text.split("<!-- AUDIT_METADATA", 1)[1].split("-->", 1)[0].strip()
        return json.loads(raw)
    except Exception:
        return {}


def _is_runner_alive() -> Optional[int]:
    with _PROC_LOCK:
        if _ACTIVE_PROC is not None and _ACTIVE_PROC.poll() is None:
            return int(_ACTIVE_PROC.pid)
    try:
        import psutil
        for proc in psutil.process_iter(["pid", "name", "cmdline"]):
            cmd = " ".join(proc.info.get("cmdline") or [])
            if "run_engine.py" in cmd and "bug-hunting-engine" in cmd:
                return int(proc.info["pid"])
    except Exception:
        pass
    return None


def _summarize_audit_rounds() -> List[Dict[str, Any]]:
    spec = _load_rounds_spec()
    cfg = _load_engine_config()
    progress = _load_json_safe(STATE_DIR / "progress.json", {})
    audit_path = STATE_DIR / "session_audit_log.jsonl"

    by_round: Dict[int, Dict[str, Any]] = {}
    if audit_path.is_file():
        for line in audit_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                rn = int(rec.get("round_num") or 0)
                if rn <= 0:
                    continue
                bucket = by_round.setdefault(
                    rn,
                    {
                        "round": rn,
                        "shards": 0,
                        "synthesis_uuid": None,
                        "all_history_zero": True,
                        "all_cache_false": True,
                        "all_cot_stripped": True,
                        "duration_sec": 0.0,
                        "status": "RUNNING",
                    },
                )
                bucket["duration_sec"] = round(bucket["duration_sec"] + float(rec.get("duration_sec") or 0.0), 2)
                if rec.get("history_message_count", -1) != 0:
                    bucket["all_history_zero"] = False
                if rec.get("cache_prompt", True) is not False:
                    bucket["all_cache_false"] = False
                if rec.get("cot_stripped") is not True:
                    bucket["all_cot_stripped"] = False
                if rec.get("stage") == "shard_scan" and rec.get("status") == "COMPLETED":
                    bucket["shards"] += 1
                elif rec.get("stage") in ("round_synthesis", "final_synthesis"):
                    bucket["synthesis_uuid"] = rec.get("session_uuid")
                    bucket["status"] = rec.get("status", "COMPLETED")
            except Exception:
                continue

    rows: List[Dict[str, Any]] = []
    for r in spec.get("rounds", []):
        rn = int(r["round"])
        tier_name = str(r["tier"])
        md_file = INVESTIGATIONS_DIR / f"{rn:02d}.md"
        meta = _parse_audit_metadata(md_file.read_text(encoding="utf-8", errors="replace")) if md_file.is_file() else {}
        effective_tier = str(meta.get("tier") or tier_name)
        aud = by_round.get(rn, {})
        state_lbl = "PENDING"
        if md_file.is_file():
            state_lbl = "COMPLETED"
        elif progress.get("status") == "SCANNING" and int(progress.get("current_round") or 0) == rn:
            state_lbl = "SCANNING"
        elif aud:
            state_lbl = str(aud.get("status", "IN_PROGRESS"))

        rows.append(
            {
                "round": rn,
                "tier": effective_tier,
                "tier_label": (cfg.get("tiers", {}).get(effective_tier) or {}).get("label", effective_tier),
                "perspective": r.get("perspective", ""),
                "state": state_lbl,
                "md_exists": md_file.is_file(),
                "session_uuid": meta.get("session_uuid") or aud.get("synthesis_uuid"),
                "shards_completed": aud.get("shards", 0),
                "duration_sec": aud.get("duration_sec", 0.0),
                "new_bugs": len(meta.get("new_bugs", [])),
                "extended_bugs": len(meta.get("extended_bugs", [])),
                "refuted_bugs": len(meta.get("refuted_bugs", [])),
                "history_zero": aud.get("all_history_zero", True) if aud else None,
                "cache_false": aud.get("all_cache_false", True) if aud else None,
                "cot_stripped": aud.get("all_cot_stripped", True) if aud else None,
            }
        )

    # Final synthesis (round 11) for currently selected/manifested project
    active_target: Optional[str] = None
    manifest_file = CONFIG_DIR / "source_manifest.json"
    if manifest_file.is_file():
        try:
            active_target = json.loads(manifest_file.read_text(encoding="utf-8")).get("target_root")
        except Exception:
            active_target = None
    active_slug = resolve_project_slug(active_target or cfg.get("default_target"))
    fin_file = REPORTS_DIR / active_slug / "final_report.md"
    if not fin_file.is_file():
        fin_file = REPORTS_DIR / "final_report.md"
    fin_aud = by_round.get(11, {})
    fin_tier = str((spec.get("final_synthesis") or {}).get("tier", "synthesis_36b"))
    fin_state = "COMPLETED" if fin_file.is_file() else (
        "SCANNING" if progress.get("stage") == "FINAL_SYNTHESIS" and progress.get("status") == "SCANNING" else str(fin_aud.get("status", "PENDING"))
    )
    rows.append(
        {
            "round": 11,
            "tier": fin_tier,
            "tier_label": (cfg.get("tiers", {}).get(fin_tier) or {}).get("label", fin_tier),
            "perspective": (spec.get("final_synthesis") or {}).get("perspective", "최종 보고서 작성"),
            "state": fin_state,
            "md_exists": fin_file.is_file(),
            "session_uuid": fin_aud.get("synthesis_uuid"),
            "shards_completed": 1 if fin_file.is_file() else 0,
            "duration_sec": fin_aud.get("duration_sec", 0.0),
            "new_bugs": 0,
            "extended_bugs": 0,
            "refuted_bugs": 0,
            "history_zero": fin_aud.get("all_history_zero", True) if fin_aud else None,
            "cache_false": fin_aud.get("all_cache_false", True) if fin_aud else None,
            "cot_stripped": fin_aud.get("all_cot_stripped", True) if fin_aud else None,
        }
    )
    return rows


# ─────────────────────────────────────────────────────────────────────────────
# HTTP Route Handlers
# ─────────────────────────────────────────────────────────────────────────────

async def index_page(request: Request) -> FileResponse:
    return FileResponse(str(STATIC_DIR / "index.html"))


async def favicon_no_content(request: Request) -> Response:
    return Response(status_code=204)


async def api_fs_presets(request: Request) -> Response:
    cfg = _load_engine_config()
    presets = []
    for p in _PRESET_TARGETS:
        pt = Path(p["path"])
        presets.append({**p, "exists": pt.is_dir()})
    active_sel = _load_json_safe(ACTIVE_SELECTION_FILE, {})
    def_raw = cfg.get("default_target") or presets[0]["path"]
    def_resolved = _resolve_safe_workspace_path(str(def_raw)) or Path(presets[0]["path"])
    return strict_json_response(
        {
            "workspace_root": str(ALLOWED_WORKSPACE_ROOT),
            "default_target": str(def_resolved),
            "active_selection": active_sel,
            "presets": presets,
        }
    )


async def api_fs_roots(request: Request) -> Response:
    raw = request.query_params.get("path") or str(ALLOWED_WORKSPACE_ROOT)
    cand = _resolve_safe_workspace_path(raw)
    if cand is None:
        return strict_json_response({"error": f"Access restricted to {ALLOWED_WORKSPACE_ROOT}"}, status_code=403)
    if not cand.is_dir():
        return strict_json_response({"error": f"Directory not found: {cand}"}, status_code=404)
    parent = str(cand.parent) if cand != ALLOWED_WORKSPACE_ROOT and cand.parent.is_relative_to(ALLOWED_WORKSPACE_ROOT) else str(ALLOWED_WORKSPACE_ROOT)
    dirs = await asyncio.to_thread(_scan_dir_children, cand)
    return strict_json_response({"current": str(cand), "parent": parent, "directories": dirs})


async def api_fs_tree(request: Request) -> Response:
    cfg = _load_engine_config()
    raw_root = request.query_params.get("root") or cfg.get("default_target") or str(ALLOWED_WORKSPACE_ROOT)
    root = _resolve_safe_workspace_path(raw_root)
    if root is None:
        return strict_json_response({"error": f"Target root must reside inside {ALLOWED_WORKSPACE_ROOT}"}, status_code=403)
    if not root.is_dir():
        return strict_json_response({"error": f"Directory not found: {root}"}, status_code=404)

    show_excluded = request.query_params.get("show_excluded", "0") in ("1", "true")
    try:
        max_depth = max(1, min(8, int(request.query_params.get("max_depth", "5"))))
    except ValueError:
        max_depth = 5

    raw_exts = request.query_params.get("exts")
    exts = (
        {e.strip().lower() if e.strip().startswith(".") else f".{e.strip().lower()}" for e in raw_exts.split(",") if e.strip()}
        if raw_exts
        else {e.lower() for e in cfg.get("include_extensions", [".py", ".js", ".ts", ".html"])}
    )

    payload = await asyncio.to_thread(
        _build_file_tree,
        root,
        show_excluded=show_excluded,
        max_depth=max_depth,
        exts=exts,
        exclude_dirs=set(cfg.get("exclude_dirs", [])),
        exclude_files=set(cfg.get("exclude_files", [])),
        default_subdirs=set(cfg.get("include_subdirs", [])),
    )
    return strict_json_response(payload)


def _probe_llm_live_telemetry(port: int, tier_name: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {"is_processing": False, "n_gen": None, "tg_tps": None, "last_line": ""}
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/slots", timeout=0.35) as resp:
            slots = json.loads(resp.read().decode("utf-8"))
            if isinstance(slots, list) and slots:
                s0 = slots[0]
                out["is_processing"] = bool(s0.get("is_processing", False))
                nt = s0.get("next_token") or []
                if isinstance(nt, list) and nt and isinstance(nt[0], dict):
                    out["n_gen"] = nt[0].get("n_decoded")
    except Exception:
        pass

    log_candidates = [LOG_DIR / f"llama_{tier_name}.log"] if tier_name else []
    log_candidates.extend(
        [LOG_DIR / "llama_fast_2b.log", LOG_DIR / "llama_precision_9b.log", LOG_DIR / "llama_synthesis_36b.log"]
    )
    for lp in log_candidates:
        if lp.is_file():
            try:
                lines = lp.read_text(encoding="utf-8", errors="replace").splitlines()[-8:]
                for ln in reversed(lines):
                    if "n_gen" in ln or "prompt eval" in ln or "load_model" in ln:
                        out["last_line"] = ln[-140:]
                        m_gen = re.search(r"n_gen\s*=\s*(\d+)", ln)
                        m_tg = re.search(r"tg\s*=\s*([0-9.]+)\s*t/s", ln)
                        if m_gen:
                            out["n_gen"] = int(m_gen.group(1))
                        if m_tg:
                            out["tg_tps"] = float(m_tg.group(1))
                        break
            except Exception:
                pass
            if out["last_line"]:
                break
    return out


def _probe_gpu_offload_telemetry(port: int, llm_port_up: bool) -> Dict[str, Any]:
    """Probes live GPU VRAM/Util/Temp via nvidia-smi and inspects active llama-server offload flags."""
    gpu_info: Dict[str, Any] = {
        "gpu_available": False,
        "gpu_name": "",
        "vram_used_mb": 0,
        "vram_total_mb": 0,
        "vram_pct": 0.0,
        "gpu_util_pct": 0,
        "temp_c": None,
        "offload_active": False,
        "offload_mode": "STANDBY",
        "backend": "",
        "ngl": None,
        "cpu_moe": False,
        "active_model": "",
        "llama_pid": None,
        "llama_ram_mb": 0,
    }

    try:
        res = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=name,memory.used,memory.total,utilization.gpu,temperature.gpu",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=1.5,
            stdin=subprocess.DEVNULL,
            **_win_popen_kwargs(),
        )
        if res.returncode == 0 and res.stdout.strip():
            first_line = res.stdout.strip().splitlines()[0]
            parts = [p.strip() for p in first_line.split(",")]
            if len(parts) >= 5:
                v_used = int(float(parts[1]))
                v_total = max(1, int(float(parts[2])))
                gpu_info["gpu_available"] = True
                gpu_info["gpu_name"] = parts[0].replace("NVIDIA GeForce ", "").replace(" Laptop GPU", "").strip()
                gpu_info["vram_used_mb"] = v_used
                gpu_info["vram_total_mb"] = v_total
                gpu_info["vram_pct"] = round((v_used / v_total) * 100.0, 1)
                gpu_info["gpu_util_pct"] = int(float(parts[3]))
                gpu_info["temp_c"] = round(float(parts[4]), 1)
    except Exception:
        pass

    if llm_port_up:
        try:
            import psutil
            pids = _find_listening_pids(port)
            target_proc = None
            for pid in pids:
                try:
                    p = psutil.Process(pid)
                    pname = (p.name() or "").lower()
                    if "llama-server" in pname:
                        target_proc = p
                        break
                except Exception:
                    continue
            if target_proc is not None:
                cmd = target_proc.cmdline() or []
                gpu_info["llama_pid"] = int(target_proc.pid)
                gpu_info["llama_ram_mb"] = int(target_proc.memory_info().rss / (1024 * 1024))
                exe_low = (cmd[0] if cmd else "").lower()
                if "cuda" in exe_low:
                    gpu_info["backend"] = "CUDA12"
                elif "vulkan" in exe_low:
                    gpu_info["backend"] = "Vulkan"
                else:
                    gpu_info["backend"] = "llama.cpp"

                for i, tok in enumerate(cmd):
                    if tok in ("-ngl", "--n-gpu-layers") and i + 1 < len(cmd):
                        try:
                            gpu_info["ngl"] = int(cmd[i + 1])
                        except ValueError:
                            pass
                    elif tok in ("-m", "--model") and i + 1 < len(cmd):
                        gpu_info["active_model"] = Path(cmd[i + 1]).stem
                    elif tok in ("--cpu-moe", "-cmoe"):
                        gpu_info["cpu_moe"] = True

                ngl_val = gpu_info["ngl"]
                if ngl_val is not None and ngl_val > 0:
                    gpu_info["offload_active"] = True
                    if gpu_info["cpu_moe"]:
                        gpu_info["offload_mode"] = "HYBRID MoE (--cpu-moe)"
                    elif ngl_val >= 90:
                        gpu_info["offload_mode"] = f"FULL GPU (-ngl {ngl_val})"
                    else:
                        gpu_info["offload_mode"] = f"HYBRID GPU (-ngl {ngl_val})"
                elif ngl_val == 0:
                    gpu_info["offload_active"] = False
                    gpu_info["offload_mode"] = "CPU ONLY (-ngl 0)"
                else:
                    gpu_info["offload_active"] = True
                    gpu_info["offload_mode"] = "GPU ACTIVE"
        except Exception:
            pass

    return gpu_info


async def api_status(request: Request) -> Response:
    progress = _load_json_safe(
        STATE_DIR / "progress.json",
        {"status": "IDLE", "stage": "IDLE", "current_round": 0, "total_rounds": 10, "overall_pct": 0.0, "round_pct": 0.0},
    )
    checkpoint = _load_json_safe(STATE_DIR / "checkpoint.json", {})
    manifest = _load_json_safe(CONFIG_DIR / "source_manifest.json", {})
    runner_pid = await asyncio.to_thread(_is_runner_alive)
    cfg = _load_engine_config()
    llm_port = int(((cfg.get("tiers") or {}).get("precision_9b") or {}).get("port", 11436))
    llm_port_up = await asyncio.to_thread(_check_port, llm_port)
    rounds = await asyncio.to_thread(_summarize_audit_rounds)

    if runner_pid is not None and progress.get("started_at"):
        try:
            started_dt = datetime.datetime.fromisoformat(str(progress["started_at"]))
            now_dt = datetime.datetime.now(started_dt.tzinfo or datetime.timezone.utc)
            progress["elapsed_sec"] = round(max(0.0, (now_dt - started_dt).total_seconds()), 1)
        except Exception:
            pass

    llm_live = (
        await asyncio.to_thread(_probe_llm_live_telemetry, llm_port, str(progress.get("tier") or ""))
        if llm_port_up
        else {"is_processing": False, "n_gen": None, "tg_tps": None, "last_line": ""}
    )
    gpu_offload = await asyncio.to_thread(_probe_gpu_offload_telemetry, llm_port, llm_port_up)

    return strict_json_response(
        {
            "runner_alive": runner_pid is not None,
            "runner_pid": runner_pid,
            "llm_port": llm_port,
            "llm_port_up": llm_port_up,
            "llm_live": llm_live,
            "gpu_offload": gpu_offload,
            "api_providers_ready": {
                "anthropic": bool(os.environ.get("ANTHROPIC_API_KEY")),
                "gemini": bool(os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")),
                "openai": bool(os.environ.get("OPENAI_API_KEY") or os.environ.get("OPENAI_BASE_URL")),
                "llama": resolve_llama_server_binary(cfg.get("llama_server_exe")) is not None,
            },
            "progress": progress,
            "checkpoint": checkpoint,
            "manifest": {
                "target_root": manifest.get("target_root"),
                "selected_paths": manifest.get("selected_paths"),
                "file_count": manifest.get("file_count", 0),
                "manifest_sha256": manifest.get("manifest_sha256"),
            },
            "rounds": rounds,
        }
    )


async def api_run_start(request: Request) -> Response:
    global _ACTIVE_PROC, _ACTIVE_LOG_HANDLE
    try:
        body = await request.json()
    except Exception:
        body = {}

    if await asyncio.to_thread(_is_runner_alive) is not None:
        return strict_json_response({"error": "Bug hunting engine is already running"}, status_code=409)

    cfg = _load_engine_config()
    raw_target = body.get("target_root") or cfg.get("default_target")
    target = _resolve_safe_workspace_path(raw_target)
    if target is None or not target.is_dir():
        return strict_json_response({"error": f"Invalid target directory inside workspace: {raw_target}"}, status_code=400)

    selected_paths = body.get("selected_paths")
    if selected_paths is not None:
        selected_paths = [str(x).replace("\\", "/").strip() for x in selected_paths if str(x).strip()]

    rounds = max(1, min(10, int(body.get("rounds") or 10)))
    shards = body.get("shards")
    shards_int = max(1, min(60, int(shards))) if shards not in (None, "", 0) else None
    fresh = bool(body.get("fresh", True))
    use_mock = bool(body.get("mock", False))
    raw_profile = str(body.get("profile") or cfg.get("default_profile") or "precision_first").strip()
    profile = raw_profile if raw_profile in ("precision_first", "classic_2b_3") else "precision_first"
    raw_provider = str(body.get("provider") or cfg.get("default_provider") or "auto").strip().lower()
    if raw_provider == "claude":
        raw_provider = "anthropic"
    provider = raw_provider if raw_provider in ("auto", "llama", "openai", "anthropic", "gemini", "mock") else "auto"
    if use_mock:
        provider = "mock"
    api_model = str(body.get("api_model") or "").strip()[:120]

    atomic_write_json(
        ACTIVE_SELECTION_FILE,
        {
            "target_root": str(target),
            "selected_paths": selected_paths,
            "rounds": rounds,
            "shards": shards_int,
            "profile": profile,
            "provider": provider,
            "api_model": api_model,
            "mock": use_mock,
            "saved_at": datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(),
        },
    )

    sel_tmp = CONFIG_DIR / "selected_paths.run.json"
    if selected_paths is not None:
        atomic_write_json(sel_tmp, selected_paths)

    py_exe = _headless_python(Path(sys.executable))
    cmd: List[str] = [
        py_exe,
        "-u",
        str(BASE_DIR / "run_engine.py"),
        "--target", str(target),
        "--rounds", str(rounds),
        "--profile", profile,
        "--provider", provider,
    ]
    if api_model:
        cmd.extend(["--api-model", api_model])
    if selected_paths is not None:
        cmd.extend(["--selected-paths-file", str(sel_tmp)])
    if shards_int is not None:
        cmd.extend(["--shards", str(shards_int)])
    if fresh:
        cmd.append("--fresh")
    if use_mock:
        cmd.append("--mock")

    def _spawn():
        global _ACTIVE_PROC, _ACTIVE_LOG_HANDLE
        with _PROC_LOCK:
            if _ACTIVE_LOG_HANDLE is not None:
                try:
                    _ACTIVE_LOG_HANDLE.close()
                except Exception:
                    pass
            CONSOLE_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
            _ACTIVE_LOG_HANDLE = open(CONSOLE_LOG_FILE, "wb")
            _ACTIVE_PROC = subprocess.Popen(
                cmd,
                cwd=str(BASE_DIR),
                stdin=subprocess.DEVNULL,
                stdout=_ACTIVE_LOG_HANDLE,
                stderr=subprocess.STDOUT,
                **_win_popen_kwargs(new_group=True),
            )
            return int(_ACTIVE_PROC.pid)

    pid = await asyncio.to_thread(_spawn)
    return strict_json_response({"status": "started", "pid": pid, "target": str(target), "rounds": rounds, "fresh": fresh, "provider": provider})


async def api_run_report_only(request: Request) -> Response:
    global _ACTIVE_PROC, _ACTIVE_LOG_HANDLE
    if await asyncio.to_thread(_is_runner_alive) is not None:
        return strict_json_response({"error": "Engine process already active"}, status_code=409)

    py_exe = _headless_python(Path(sys.executable))
    cmd = [py_exe, "-u", str(BASE_DIR / "run_engine.py"), "--report-only"]

    def _spawn():
        global _ACTIVE_PROC, _ACTIVE_LOG_HANDLE
        with _PROC_LOCK:
            if _ACTIVE_LOG_HANDLE is not None:
                try:
                    _ACTIVE_LOG_HANDLE.close()
                except Exception:
                    pass
            _ACTIVE_LOG_HANDLE = open(CONSOLE_LOG_FILE, "ab")
            _ACTIVE_PROC = subprocess.Popen(
                cmd,
                cwd=str(BASE_DIR),
                stdin=subprocess.DEVNULL,
                stdout=_ACTIVE_LOG_HANDLE,
                stderr=subprocess.STDOUT,
                **_win_popen_kwargs(new_group=True),
            )
            return int(_ACTIVE_PROC.pid)

    pid = await asyncio.to_thread(_spawn)
    return strict_json_response({"status": "started", "pid": pid, "mode": "report-only"})


async def api_run_stop(request: Request) -> Response:
    global _ACTIVE_PROC, _ACTIVE_LOG_HANDLE
    pids_to_kill = set()
    runner_pid = await asyncio.to_thread(_is_runner_alive)
    if runner_pid:
        pids_to_kill.add(runner_pid)

    cfg = _load_engine_config()
    llm_port = int(((cfg.get("tiers") or {}).get("precision_9b") or {}).get("port", 11436))
    for lpid in await asyncio.to_thread(_find_listening_pids, llm_port):
        pids_to_kill.add(lpid)

    for pid in pids_to_kill:
        try:
            await asyncio.to_thread(_terminate_pid, pid)
        except Exception:
            pass

    with _PROC_LOCK:
        _ACTIVE_PROC = None
        if _ACTIVE_LOG_HANDLE is not None:
            try:
                _ACTIVE_LOG_HANDLE.close()
            except Exception:
                pass
            _ACTIVE_LOG_HANDLE = None

    prog = _load_json_safe(STATE_DIR / "progress.json", {})
    if prog:
        prog["status"] = "STOPPED"
        prog["updated_at"] = datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat()
        atomic_write_json(STATE_DIR / "progress.json", prog)

    return strict_json_response({"status": "stopped", "killed_pids": sorted(pids_to_kill)})


async def api_ledger(request: Request) -> Response:
    ledger = BugLedger(BUGS_DIR / "ledger.json")
    stats = ledger.summary_stats()
    bugs = [b.model_dump(mode="json") for b in sorted(ledger.bugs.values(), key=lambda x: x.bug_id)]
    return strict_json_response({"stats": stats, "bugs": bugs})


async def api_reports_list(request: Request) -> Response:
    items: List[Dict[str, Any]] = []
    for r in range(1, 11):
        name = f"{r:02d}.md"
        p = INVESTIGATIONS_DIR / name
        if p.is_file():
            txt = p.read_text(encoding="utf-8", errors="replace")
            meta = _parse_audit_metadata(txt)
            items.append(
                {
                    "name": name,
                    "kind": "investigation",
                    "round": r,
                    "size_bytes": p.stat().st_size,
                    "mtime": datetime.datetime.fromtimestamp(p.stat().st_mtime).isoformat(),
                    "tier": meta.get("tier"),
                    "perspective": meta.get("perspective"),
                    "session_uuid": meta.get("session_uuid"),
                    "new_count": len(meta.get("new_bugs", [])),
                    "extended_count": len(meta.get("extended_bugs", [])),
                    "refuted_count": len(meta.get("refuted_bugs", [])),
                }
            )
    migrate_legacy_v1_report(REPORTS_DIR, BUGS_DIR / "ledger.json")
    preset_labels = {p["id"]: p["label"] for p in _PRESET_TARGETS}
    all_proj_reports = list_all_project_reports(REPORTS_DIR)
    max_ver_by_slug: Dict[str, int] = {}
    for slug, ver_num, _ in all_proj_reports:
        if ver_num > max_ver_by_slug.get(slug, 0):
            max_ver_by_slug[slug] = ver_num

    for slug, ver_num, vpath in reversed(all_proj_reports):
        vtxt = vpath.read_text(encoding="utf-8", errors="replace")
        vmeta = _parse_audit_metadata(vtxt)
        target_root = vmeta.get("target_root") or extract_target_root_from_markdown(vtxt)
        eff_slug = str(vmeta.get("project_slug") or slug)
        proj_label = preset_labels.get(eff_slug) or vmeta.get("project_name") or resolve_project_display_name(target_root) or eff_slug
        is_latest = ver_num == max_ver_by_slug.get(slug, ver_num)
        rel_name = vpath.relative_to(REPORTS_DIR).as_posix()
        items.append(
            {
                "name": rel_name,
                "display_name": vpath.name,
                "kind": "final_report",
                "project_slug": eff_slug,
                "project_label": proj_label,
                "target_root": target_root,
                "version": ver_num,
                "latest_for_project": is_latest,
                "round": 11 + ver_num,
                "size_bytes": vpath.stat().st_size,
                "mtime": datetime.datetime.fromtimestamp(vpath.stat().st_mtime).isoformat(),
                "tier": vmeta.get("tier") or "synthesis_36b",
                "model_id": vmeta.get("model_id"),
                "perspective": f"최종 종합 보고서 v{ver_num}" + (" (Latest)" if is_latest else ""),
            }
        )
    if not all_proj_reports:
        fin = REPORTS_DIR / "final_report.md"
        if fin.is_file():
            items.append(
                {
                    "name": "final_report.md",
                    "display_name": "final_report.md",
                    "kind": "final_report",
                    "project_slug": "default",
                    "project_label": "default",
                    "version": 1,
                    "latest_for_project": True,
                    "round": 11,
                    "size_bytes": fin.stat().st_size,
                    "mtime": datetime.datetime.fromtimestamp(fin.stat().st_mtime).isoformat(),
                    "tier": "synthesis_36b",
                    "perspective": "13개 섹션 최종 종합 버그 분석 보고서",
                }
            )
    return strict_json_response({"reports": items})


async def api_reports_read(request: Request) -> Response:
    name = (request.query_params.get("name") or "").strip()
    if not _REPORT_NAME_RE.fullmatch(name):
        return strict_json_response({"error": "Invalid report name"}, status_code=400)
    if re.fullmatch(r"(0[1-9]|10)\.md", name):
        target = INVESTIGATIONS_DIR / name
    else:
        reports_root = REPORTS_DIR.resolve()
        target = (REPORTS_DIR / name).resolve()
        if not target.is_relative_to(reports_root):
            return strict_json_response({"error": "Invalid report path"}, status_code=400)
    if not target.is_file():
        return strict_json_response({"error": f"Report not generated yet: {name}"}, status_code=404)
    raw = target.read_text(encoding="utf-8", errors="replace")
    meta = _parse_audit_metadata(raw)
    if "/" in name and not meta.get("project_slug"):
        meta["project_slug"] = name.split("/", 1)[0]
    if not meta.get("target_root"):
        tr = extract_target_root_from_markdown(raw)
        if tr:
            meta["target_root"] = tr
    return strict_json_response({"name": name, "metadata": meta, "content": raw})


async def api_logs_tail(request: Request) -> Response:
    src = (request.query_params.get("source") or "console").strip()
    try:
        max_lines = max(10, min(500, int(request.query_params.get("lines", "150"))))
    except ValueError:
        max_lines = 150

    log_map = {
        "console": CONSOLE_LOG_FILE,
        "llama_fast_2b": LOG_DIR / "llama_fast_2b.log",
        "llama_precision_9b": LOG_DIR / "llama_precision_9b.log",
        "llama_synthesis_36b": LOG_DIR / "llama_synthesis_36b.log",
    }
    lp = log_map.get(src)
    if lp is None:
        return strict_json_response({"error": "Unknown log source"}, status_code=400)
    if not lp.is_file():
        return strict_json_response({"source": src, "lines": [], "exists": False})

    lines = lp.read_text(encoding="utf-8", errors="replace").splitlines()[-max_lines:]
    return strict_json_response({"source": src, "lines": lines, "exists": True})


async def api_config(request: Request) -> Response:
    cfg = _load_engine_config()
    spec = _load_rounds_spec()
    tier_checks: Dict[str, Any] = {}
    for tname, tcfg in (cfg.get("tiers") or {}).items():
        mp = Path(tcfg.get("model_path", ""))
        fallbacks = [p for p in tcfg.get("fallback_models", []) if Path(p).is_file()]
        tier_checks[tname] = {
            "label": tcfg.get("label"),
            "model_path": str(mp),
            "model_exists": mp.is_file(),
            "fallbacks_ready": len(fallbacks),
            "ctx_size": tcfg.get("ctx_size"),
            "ngl": tcfg.get("ngl"),
        }
    return strict_json_response({"engine_config": cfg, "rounds_spec": spec, "tier_checks": tier_checks})


routes = [
    Route("/", index_page),
    Route("/favicon.ico", favicon_no_content),
    Route("/api/fs/presets", api_fs_presets),
    Route("/api/fs/roots", api_fs_roots),
    Route("/api/fs/tree", api_fs_tree),
    Route("/api/status", api_status),
    Route("/api/run/start", api_run_start, methods=["POST"]),
    Route("/api/run/stop", api_run_stop, methods=["POST"]),
    Route("/api/run/report-only", api_run_report_only, methods=["POST"]),
    Route("/api/ledger", api_ledger),
    Route("/api/reports/list", api_reports_list),
    Route("/api/reports/read", api_reports_read),
    Route("/api/logs/tail", api_logs_tail),
    Route("/api/config", api_config),
    Mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static"),
]

app = Starlette(debug=False, routes=routes)


def main(host: str = "127.0.0.1", port: int = 7400) -> None:
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    use_colors = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
    uvicorn.run(app, host=host, port=port, log_level="info", use_colors=use_colors)


if __name__ == "__main__":
    main()
