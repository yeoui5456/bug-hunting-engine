"""Independent 11th-Session Final Bug Analysis Report Synthesizer (Qwen3.6-36B-A3B)."""
from __future__ import annotations

import datetime
import json
import re
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from jinja2 import Environment, FileSystemLoader

from .isolation import IsolatedSessionExecutor, verify_10_round_isolation_gate
from .ledger import BugLedger
from .models import BugRecord, ProgressState, Severity, VerificationStatus, atomic_write_json, atomic_write_text, strict_json_dumps
from .providers import BaseStatelessProvider


_VERSION_RE = re.compile(r"^final_report_v(\d+)\.md$")
_SLUG_RE = re.compile(r"[^a-z0-9_-]+")


def resolve_project_slug(target_root: Optional[str]) -> str:
    """Derives a safe lowercase directory slug from a target repository path."""
    raw = str(target_root or "").strip().rstrip("\\/")
    if not raw:
        return "default"
    leaf = Path(raw).name.strip().lower()
    slug = _SLUG_RE.sub("_", leaf).strip("_")
    return slug or "default"


def resolve_project_display_name(target_root: Optional[str]) -> str:
    """Extracts a clean readable repository display name from a target path."""
    raw = str(target_root or "").strip().rstrip("\\/")
    if not raw:
        return "default"
    return Path(raw).name.strip() or raw


def extract_target_root_from_markdown(text: str) -> Optional[str]:
    """Reads target_root either from AUDIT_METADATA JSON or markdown overview bullets."""
    m_meta = re.search(r"<!--\s*AUDIT_METADATA\s*\n(.*?)\n-->", text, re.DOTALL)
    if m_meta:
        try:
            parsed = json.loads(m_meta.group(1))
            if isinstance(parsed, dict) and parsed.get("target_root"):
                return str(parsed["target_root"])
        except Exception:
            pass
    m_line = re.search(r"\*\*대상 프로젝트\*\*:\s*`([^`]+)`", text)
    return m_line.group(1).strip() if m_line else None


def migrate_legacy_v1_report(
    reports_dir: Path,
    ledger_path: Optional[Path] = None,
    target_root: Optional[str] = None,
) -> Optional[int]:
    """
    Preserves an existing unversioned `final_report.md` as `<project>/final_report_v1.md`
    (or root `final_report_v1.md` if target_root is unknown) before new synthesis runs.
    """
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    unversioned = reports_dir / "final_report.md"

    inferred_target = target_root
    if not inferred_target and unversioned.is_file():
        try:
            inferred_target = extract_target_root_from_markdown(
                unversioned.read_text(encoding="utf-8", errors="replace")[:4000]
            )
        except Exception:
            inferred_target = None

    dest_dir = (reports_dir / resolve_project_slug(inferred_target)) if inferred_target else reports_dir
    dest_dir.mkdir(parents=True, exist_ok=True)
    snap_dir = dest_dir / "snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)

    existing_vers = [
        int(m.group(1))
        for p in dest_dir.glob("final_report_v*.md")
        if (m := _VERSION_RE.match(p.name))
    ]
    if unversioned.is_file() and not existing_vers:
        v1_path = dest_dir / "final_report_v1.md"
        shutil.copy2(unversioned, v1_path)
        shutil.copy2(unversioned, dest_dir / "final_report.md")
        if ledger_path is not None and Path(ledger_path).is_file():
            shutil.copy2(ledger_path, snap_dir / "ledger_v1.json")
        return 1
    return max(existing_vers) if existing_vers else None


def list_report_versions(
    reports_dir: Path,
    project_slug: Optional[str] = None,
) -> List[Tuple[int, Path]]:
    """
    Lists `(version, path)` sorted ascending for `project_slug` (or single/flat directory when
    `project_slug` is None).
    """
    root = Path(reports_dir)
    if not root.is_dir():
        return []

    versions: List[Tuple[int, Path]] = []
    if project_slug:
        scan_dir = root / project_slug
        if scan_dir.is_dir():
            for p in scan_dir.glob("final_report_v*.md"):
                if (m := _VERSION_RE.match(p.name)):
                    versions.append((int(m.group(1)), p))
        versions.sort(key=lambda t: t[0])
        return versions

    for p in root.glob("final_report_v*.md"):
        if (m := _VERSION_RE.match(p.name)):
            versions.append((int(m.group(1)), p))
    if not versions:
        # Backward-compat: if reports exist under a single project subdirectory, surface them cleanly
        sub_dirs = [d for d in root.iterdir() if d.is_dir() and d.name != "snapshots"]
        sub_hits: List[Tuple[int, Path]] = []
        for d in sorted(sub_dirs):
            d_vers: List[Tuple[int, Path]] = []
            for p in d.glob("final_report_v*.md"):
                if (m := _VERSION_RE.match(p.name)):
                    d_vers.append((int(m.group(1)), p))
            if d_vers:
                sub_hits.extend(d_vers)
        if len({p.parent for _, p in sub_hits}) <= 1:
            versions = sub_hits
    versions.sort(key=lambda t: t[0])
    return versions


def list_all_project_reports(reports_dir: Path) -> List[Tuple[str, int, Path]]:
    """Returns `[(project_slug, version, path), ...]` across every project directory."""
    root = Path(reports_dir)
    if not root.is_dir():
        return []

    entries: List[Tuple[str, int, Path]] = []
    for sub in sorted(root.iterdir()):
        if not sub.is_dir() or sub.name == "snapshots":
            continue
        for p in sub.glob("final_report_v*.md"):
            if (m := _VERSION_RE.match(p.name)):
                entries.append((sub.name, int(m.group(1)), p))

    # Include any remaining unmigrated flat files tagged cleanly by extracted target_root
    for p in sorted(root.glob("final_report_v*.md")):
        if not (m := _VERSION_RE.match(p.name)):
            continue
        try:
            inferred = extract_target_root_from_markdown(p.read_text(encoding="utf-8", errors="replace")[:4000])
        except Exception:
            inferred = None
        slug = resolve_project_slug(inferred) if inferred else "legacy"
        entries.append((slug, int(m.group(1)), p))

    entries.sort(key=lambda t: (t[0], t[1]))
    return entries


class FinalReportSynthesizer:
    """Produces the 13-section final_report.md ONLY after verifying all 10 isolated rounds."""

    def __init__(
        self,
        base_dir: Path,
        config: Dict[str, Any],
        rounds_spec: Dict[str, Any],
        provider: BaseStatelessProvider,
    ) -> None:
        self.base_dir = Path(base_dir)
        self.config = config
        self.rounds_spec = rounds_spec
        self.provider = provider

        self.investigations_dir = self.base_dir / "investigations"
        self.reports_dir = self.base_dir / "reports"
        self.state_dir = self.base_dir / "state"
        self.manifest_path = self.base_dir / "config" / "source_manifest.json"
        self.audit_log_path = self.state_dir / "session_audit_log.jsonl"
        self.ledger = BugLedger(self.base_dir / "bugs" / "ledger.json")
        self.jinja = Environment(
            loader=FileSystemLoader(str(self.base_dir / "prompts" / "templates")),
            autoescape=False,
        )

    def generate_final_report(self, *, total_rounds: int = 10) -> Path:
        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        manifest_sha256 = str(manifest["manifest_sha256"])

        gate_ok, gate_msg = verify_10_round_isolation_gate(
            self.audit_log_path,
            self.investigations_dir,
            manifest_sha256,
            total_rounds=total_rounds,
        )
        if not gate_ok:
            raise RuntimeError(f"10-Round Isolation Gate failed: {gate_msg}")

        synth_spec = self.rounds_spec["final_synthesis"]
        tier_name = str(synth_spec["tier"])
        tier_cfg = self.config["tiers"][tier_name]

        iso_cfg = self.config.get("strict_isolation", {})
        executor = IsolatedSessionExecutor(
            self.audit_log_path,
            erase_slot_between_calls=bool(iso_cfg.get("erase_llama_slot_between_calls", True)),
            cache_prompt=bool(iso_cfg.get("cache_prompt", False)),
        )

        md_files = [f"investigations/{r:02d}.md" for r in range(1, total_rounds + 1)]
        round_summaries: List[str] = []
        round_rows: List[str] = []
        for r in range(1, total_rounds + 1):
            p = self.investigations_dir / f"{r:02d}.md"
            txt = p.read_text(encoding="utf-8", errors="replace")
            round_summaries.append(f"### Round {r:02d}\n{txt[:1600]}")
            # Parse YAML/JSON audit metadata block
            r_meta = {}
            if "<!-- AUDIT_METADATA" in txt:
                try:
                    raw_meta = txt.split("<!-- AUDIT_METADATA", 1)[1].split("-->", 1)[0].strip()
                    r_meta = json.loads(raw_meta)
                except Exception:
                    r_meta = {}
            round_rows.append(
                f"| {r:02d} | `{r_meta.get('tier', '-')}` | {r_meta.get('perspective', '-')} | "
                f"`{r_meta.get('session_uuid', '-')}` | {len(r_meta.get('new_bugs', []))} | "
                f"{len(r_meta.get('extended_bugs', []))} | {len(r_meta.get('refuted_bugs', []))} |"
            )

        ordered_all: List[BugRecord] = sorted(self.ledger.bugs.values(), key=lambda x: x.bug_id)
        compact_items = [
            {
                "id": b.bug_id,
                "title": b.title[:70],
                "loc": f"{b.file_path}:{b.line_start}",
                "sev": b.severity.value,
                "status": b.verification_status.value,
                "cause": b.root_cause[:110],
                "guards": b.ast_guard_hints[:2],
            }
            for b in ordered_all
        ]
        compact_ledger = strict_json_dumps(
            {
                "stats": self.ledger.summary_stats(),
                "bugs": compact_items,
            },
            indent=None,
        )
        tpl = self.jinja.get_template("final_synthesis.md.j2")
        prompt_text = tpl.render(
            ledger_json=compact_ledger[:14000],
            round_summaries="\n\n".join(round_summaries)[:8000],
        )

        progress_path = self.state_dir / "progress.json"
        prev_prog = {}
        if progress_path.is_file():
            try:
                prev_prog = json.loads(progress_path.read_text(encoding="utf-8"))
            except Exception:
                prev_prog = {}

        def _update_final_progress(status_val: str, stage_val: str, pct_val: float, action_msg: str, sess_id: str = "") -> None:
            stats_now = self.ledger.summary_stats()
            now_dt = datetime.datetime.now(datetime.timezone.utc).astimezone()
            started_str = str(prev_prog.get("started_at") or "")
            elapsed_val = float(prev_prog.get("elapsed_sec") or 0.0)
            if started_str:
                try:
                    elapsed_val = max(0.0, (now_dt - datetime.datetime.fromisoformat(started_str)).total_seconds())
                except Exception:
                    pass
            prog = ProgressState(
                status=status_val,
                stage=stage_val,
                current_round=total_rounds + 1,
                total_rounds=total_rounds,
                tier=tier_name,
                perspective=synth_spec["perspective"],
                shard_done=1 if status_val == "COMPLETED" else 0,
                shard_total=1,
                overall_pct=pct_val,
                round_pct=100.0 if status_val == "COMPLETED" else 15.0,
                current_action=action_msg,
                bugs_total=int(stats_now["bugs_total"]),
                bugs_by_severity=dict(stats_now["bugs_by_severity"]),
                duplicates_merged=int(stats_now["duplicates_merged"]),
                false_positives=int(stats_now["false_positives"]),
                active_session_uuid=sess_id,
                started_at=started_str,
                elapsed_sec=round(elapsed_val, 1),
                eta_sec=0.0 if status_val == "COMPLETED" else None,
                updated_at=now_dt.isoformat(),
            )
            atomic_write_json(progress_path, prog.model_dump(mode="json"))

        _update_final_progress("SCANNING", "FINAL_SYNTHESIS", 96.0, f"독립 11회차 최종 보고서 합성 중 ({tier_name})...")

        try:
            self.provider.ensure_tier(tier_name, tier_cfg)
            narrative, synth_audit = executor.execute_stateless(
                self.provider,
                round_num=total_rounds + 1,
                stage="final_synthesis",
                shard_index=0,
                tier=tier_name,
                model_id=self.provider.model_id,
                perspective=synth_spec["perspective"],
                system_prompt=(
                    "Independent Final Bug Report Synthesizer. "
                    "Use strictly verified ledger data and produce deep actionable Korean Markdown."
                ),
                user_prompt=prompt_text,
                input_md_files=md_files,
                source_manifest_sha256=manifest_sha256,
                max_tokens=int(tier_cfg.get("max_tokens", 3000)),
                temperature=float(tier_cfg.get("temperature", 0.1)),
            )
        finally:
            self.provider.close()

        stats = self.ledger.summary_stats()
        ordered_bugs: List[BugRecord] = sorted(self.ledger.bugs.values(), key=lambda x: x.bug_id)
        active_bugs = [b for b in ordered_bugs if b.verification_status != VerificationStatus.FALSE_POSITIVE]
        false_pos_bugs = [b for b in ordered_bugs if b.verification_status == VerificationStatus.FALSE_POSITIVE]

        # Scope report versioning strictly per target project so separate projects start at v1
        target_root = str(manifest.get("target_root") or self.config.get("default_target") or "")
        project_slug = resolve_project_slug(target_root)
        project_name = resolve_project_display_name(target_root)
        proj_reports_dir = self.reports_dir / project_slug
        migrate_legacy_v1_report(self.reports_dir, self.base_dir / "bugs" / "ledger.json", target_root=target_root)
        existing_vers = list_report_versions(self.reports_dir, project_slug=project_slug)
        report_ver = (existing_vers[-1][0] + 1) if existing_vers else 1
        snap_dir = proj_reports_dir / "snapshots"
        snap_dir.mkdir(parents=True, exist_ok=True)
        prev_ver = report_ver - 1 if report_ver > 1 else None
        delta_section: List[str] = []
        if prev_ver is not None:
            prev_snap_file = snap_dir / f"ledger_v{prev_ver}.json"
            prev_bugs_raw: List[Dict[str, Any]] = []
            if prev_snap_file.is_file():
                try:
                    prev_bugs_raw = json.loads(prev_snap_file.read_text(encoding="utf-8")).get("bugs", [])
                except Exception:
                    prev_bugs_raw = []
            prev_active = [r for r in prev_bugs_raw if r.get("verification_status") != "FALSE POSITIVE"]
            prev_fp = [r for r in prev_bugs_raw if r.get("verification_status") == "FALSE POSITIVE"]
            prev_locs = {f"{r.get('file_path')}:{r.get('symbol')}" for r in prev_active}
            cur_locs = {f"{b.file_path}:{b.symbol}" for b in active_bugs}
            resolved_locs = sorted(prev_locs - cur_locs)
            newly_added = sorted(cur_locs - prev_locs)
            delta_section = [
                f"## 0. 버전 비교 및 누적 개선 요약 (`v{report_ver}` vs `v{prev_ver}`)",
                f"- **이전 버전 (`v{prev_ver}`)**: 전체 `{len(prev_bugs_raw)}`건 (유효 `{len(prev_active)}`건, 오탐 반증 `{len(prev_fp)}`건)",
                f"- **현재 버전 (`v{report_ver}`)**: 전체 `{len(ordered_bugs)}`건 (유효 `{len(active_bugs)}`건, 오탐 반증 `{len(false_pos_bugs)}`건, 중복 병합 `{stats['duplicates_merged']}`건)",
                f"- **유효 버그 순변화**: `{len(active_bugs) - len(prev_active):+d}`건 | **사라진/수정된 결함 위치**: `{len(resolved_locs)}`곳 | **신규 발굴 위치**: `{len(newly_added)}`곳",
                (f"- **이번 버전 신규 발굴 예시**: " + ", ".join(f"`{x}`" for x in newly_added[:8])) if newly_added else "- **신규 발굴 위치**: 없음",
                (f"- **이전 대비 해소/반증 제외 위치**: " + ", ".join(f"`{x}`" for x in resolved_locs[:8])) if resolved_locs else "- **이전 대비 해소/반증 제외 위치**: 없음",
                "",
            ]

        all_bug_rows = [
            f"| `{b.bug_id}` | {b.title} | `{b.file_path}:{b.line_start}` | `{b.severity.value}` | `{b.verification_status.value}` | `R{b.first_seen_round:02d}` |"
            for b in ordered_bugs
        ]
        dedup_bug_rows = [
            f"| `{b.bug_id}` | {b.title} | `{b.file_path}` (`{b.symbol}`) | {b.seen_in_rounds} | 확장 {len(b.extensions)}건 |"
            for b in active_bugs
        ]

        cause_blocks: List[str] = []
        for b in ordered_bugs:
            ext_notes = "\n".join(f"  - R{e.round_num:02d} ({e.relation.value}): {e.note}" for e in b.extensions)
            cause_blocks.append(
                f"### {b.bug_id}: {b.title} (`{b.verification_status.value}`)\n"
                f"- **위치**: `{b.file_path}:{b.line_start}-{b.line_end}` (`{b.symbol}`)\n"
                f"- **근본 원인**: {b.root_cause}\n"
                f"- **발생 조건**: {b.trigger_condition}"
                + (f"\n- **확장/반증 이력**:\n{ext_notes}" if ext_notes else "")
            )

        sev_blocks: List[str] = []
        for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
            group = [b for b in active_bugs if b.severity == sev]
            lines_grp = "\n".join(f"- **`{b.bug_id}`** `{b.file_path}:{b.line_start}` — {b.title} (`{b.verification_status.value}`)" for b in group) or "- 없음"
            sev_blocks.append(f"### {sev.value} ({len(group)}건)\n{lines_grp}")

        now_iso = datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat()
        actual_model = getattr(synth_audit, "model_id", self.provider.model_id)
        is_fb = bool(getattr(self.provider, "is_fallback_model", False))
        model_note = f"{actual_model} (fallback)" if is_fb else actual_model
        fin_meta = strict_json_dumps(
            {
                "report_version": report_ver,
                "previous_version": prev_ver,
                "project_slug": project_slug,
                "project_name": project_name,
                "target_root": target_root,
                "tier": tier_name,
                "model_id": actual_model,
                "is_fallback_model": is_fb,
                "session_uuid": synth_audit.session_uuid,
                "source_manifest_sha256": manifest_sha256,
                "bugs_total": len(ordered_bugs),
                "active_bugs": len(active_bugs),
                "false_positives": len(false_pos_bugs),
                "generated_at": now_iso,
            },
            indent=2,
        )
        report_parts = [
            f"<!-- AUDIT_METADATA\n{fin_meta}\n-->\n",
            f"# Autonomous Deep Bug Hunting Engine — 최종 버그 분석 보고서 (`{project_name}` · `v{report_ver}`)\n",
            *delta_section,
            "## 1. 프로젝트 분석 개요",
            f"- **프로젝트 식별자**: `{project_slug}` (`{project_name}`)",
            f"- **보고서 버전**: `v{report_ver}` (이전 버전: `{f'v{prev_ver}' if prev_ver else 'None (초기 버전)'}`)",
            f"- **대상 프로젝트**: `{manifest.get('target_root')}`",
            f"- **분석 파일 수**: `{manifest.get('file_count')}`개",
            f"- **기준 스냅샷 해시 (`SHA-256`)**: `{manifest_sha256}`",
            f"- **격리 검증 상태**: `{gate_msg}` (10회 독립 세션 + 독립 11회 종합 세션 `{synth_audit.session_uuid}`)",
            f"- **최종 작성 시각**: `{now_iso}`",
            f"- **최종 종합 실사용 모델**: `{model_note}` (tier=`{tier_name}`)\n",
            "## 2. 10회 탐구 진행 결과",
            "| 회차 | 티어 | 관점 | 독립 Session UUID | 신규 | 확장 | 반증 |",
            "|---|---|---|---|---:|---:|---:|",
            *round_rows,
            "",
            "## 3. 전체 버그 목록",
            "| ID | 제목 | 위치 | 심각도 | 검증 상태 | 최초 발견 |",
            "|---|---|---|---|---|---|",
            *(all_bug_rows or ["| - | 발견된 버그 없음 | - | - | - | - |"]),
            "",
            "## 4. 중복 제거된 버그 목록",
            f"- **유효 고유 버그**: `{len(active_bugs)}`건 (중복 병합 `{stats['duplicates_merged']}`건, 오탐 반증 제외 `{len(false_pos_bugs)}`건)\n",
            "| ID | 제목 | 모듈 / 심볼 | 관찰 회차 | 누적 확장 |",
            "|---|---|---|---|---|",
            *(dedup_bug_rows or ["| - | 없음 | - | - | - |"]),
            "",
            "## 5. 버그별 발생 원인",
            *(cause_blocks or ["- 발견된 버그 없음"]),
            "",
            "## 6. 심각도별 분류",
            *sev_blocks,
            "",
            narrative.strip(),
            "",
        ]
        rendered_md = "\n".join(report_parts)
        ver_path = proj_reports_dir / f"final_report_v{report_ver}.md"
        out_path = proj_reports_dir / "final_report.md"
        atomic_write_text(ver_path, rendered_md)
        atomic_write_text(out_path, rendered_md)
        atomic_write_json(
            snap_dir / f"ledger_v{report_ver}.json",
            {
                "version": report_ver,
                "project_slug": project_slug,
                "target_root": target_root,
                "generated_at": now_iso,
                "model_id": actual_model,
                "stats": stats,
                "bugs": [b.model_dump(mode="json") for b in ordered_bugs],
            },
        )
        _update_final_progress("COMPLETED", "COMPLETED", 100.0, f"[{project_name}] 10회 탐구 및 최종 보고서 v{report_ver} 작성 완료", synth_audit.session_uuid)
        return ver_path
