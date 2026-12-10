"""10-Round Zero-Memory Isolated Bug Hunting Orchestrator."""
from __future__ import annotations

import datetime
import json
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from jinja2 import Environment, FileSystemLoader

from .isolation import IsolatedSessionExecutor
from .ledger import BugLedger
from .models import (
    BugRecord,
    CheckpointState,
    ProgressState,
    RelationType,
    VerificationStatus,
    atomic_write_json,
    atomic_write_text,
    strict_json_dumps,
)
from .providers import BaseStatelessProvider
from .reporter import migrate_legacy_v1_report
from .snapshot import SourceSnapshotManager
from .static_probe import analyze_snapshot, build_source_shards
from .verifier import (
    extract_full_scope_window,
    parse_candidates_from_llm,
    verify_candidate_against_snapshot,
)


class BugHuntingOrchestrator:
    """Executes Rounds 01..10 with tiered models (2B -> 9B) and strict stateless isolation."""

    def __init__(
        self,
        base_dir: Path,
        config: Dict[str, Any],
        rounds_spec: Dict[str, Any],
        provider: BaseStatelessProvider,
        *,
        on_progress: Optional[Callable[[ProgressState], None]] = None,
    ) -> None:
        self.base_dir = Path(base_dir)
        self.config = config
        self.rounds_spec = rounds_spec
        self.provider = provider
        self.on_progress = on_progress

        self.snapshot_dir = self.base_dir / "source" / "target_project"
        self.manifest_path = self.base_dir / "config" / "source_manifest.json"
        self.investigations_dir = self.base_dir / "investigations"
        self.reports_dir = self.base_dir / "reports"
        self.state_dir = self.base_dir / "state"
        self.bugs_dir = self.base_dir / "bugs"
        for d in (self.investigations_dir, self.reports_dir, self.state_dir, self.bugs_dir):
            d.mkdir(parents=True, exist_ok=True)

        self.checkpoint_path = self.state_dir / "checkpoint.json"
        self.progress_path = self.state_dir / "progress.json"
        self.audit_log_path = self.state_dir / "session_audit_log.jsonl"
        self.ledger = BugLedger(self.bugs_dir / "ledger.json")

        iso_cfg = config.get("strict_isolation", {})
        self.executor = IsolatedSessionExecutor(
            self.audit_log_path,
            erase_slot_between_calls=bool(iso_cfg.get("erase_llama_slot_between_calls", True)),
            cache_prompt=bool(iso_cfg.get("cache_prompt", False)),
        )
        self.jinja = Environment(
            loader=FileSystemLoader(str(self.base_dir / "prompts" / "templates")),
            autoescape=False,
        )

    def _build_prior_context(self, current_round: int, max_chars: int) -> tuple[str, List[str]]:
        if current_round <= 1:
            return "", []
        input_mds: List[str] = []
        blocks: List[str] = []

        # Include canonical deduplicated ledger first so BUG-NNN IDs & statuses remain exact
        if self.ledger.bugs:
            compact_bugs = [
                {
                    "bug_id": b.bug_id,
                    "title": b.title,
                    "file": f"{b.file_path}:{b.line_start}-{b.line_end}",
                    "symbol": b.symbol,
                    "severity": b.severity.value,
                    "status": b.verification_status.value,
                    "root_cause": b.root_cause[:180],
                    "ast_guards": b.ast_guard_hints[:3],
                    "seen_in_rounds": b.seen_in_rounds,
                }
                for b in sorted(self.ledger.bugs.values(), key=lambda x: x.bug_id)
            ]
            blocks.append("### Canonical Bug Ledger\n" + strict_json_dumps(compact_bugs, indent=None))

        for prev in range(1, current_round):
            md_path = self.investigations_dir / f"{prev:02d}.md"
            if md_path.exists():
                rel = f"investigations/{prev:02d}.md"
                input_mds.append(rel)
                raw_md = md_path.read_text(encoding="utf-8", errors="replace")
                # Prefer recent rounds in full if budget requires clipping older verbose sections
                per_doc_cap = max(800, (max_chars // max(1, current_round - 1)))
                excerpt = raw_md if len(raw_md) <= per_doc_cap else (raw_md[:per_doc_cap] + "\n... [clipped to budget]")
                blocks.append(f"### Prior Investigation: {rel}\n{excerpt}")

        joined = "\n\n".join(blocks)
        if len(joined) > max_chars:
            joined = joined[:max_chars] + "\n... [prior MD context capped at budget]"
        return joined, input_mds

    def _emit_progress(
        self,
        *,
        status: str,
        stage: str,
        round_num: int,
        total_rounds: int,
        tier: str,
        perspective: str,
        shard_done: int,
        shard_total: int,
        overall_pct: float,
        round_pct: float,
        current_action: str,
        current_files: Optional[List[str]] = None,
        session_uuid: str = "",
        started_at: str = "",
        elapsed_sec: float = 0.0,
        eta_sec: Optional[float] = None,
    ) -> None:
        stats = self.ledger.summary_stats()
        prog = ProgressState(
            status=status,
            stage=stage,
            current_round=round_num,
            total_rounds=total_rounds,
            tier=tier,
            perspective=perspective,
            shard_done=shard_done,
            shard_total=shard_total,
            overall_pct=round(max(0.0, min(100.0, overall_pct)), 1),
            round_pct=round(max(0.0, min(100.0, round_pct)), 1),
            current_action=current_action,
            current_files=list(current_files or []),
            bugs_total=int(stats["bugs_total"]),
            bugs_by_severity=dict(stats["bugs_by_severity"]),
            duplicates_merged=int(stats["duplicates_merged"]),
            false_positives=int(stats["false_positives"]),
            active_session_uuid=session_uuid,
            started_at=started_at,
            elapsed_sec=round(max(0.0, elapsed_sec), 1),
            eta_sec=round(eta_sec, 1) if eta_sec is not None else None,
            updated_at=datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(),
        )
        atomic_write_json(self.progress_path, prog.model_dump(mode="json"))
        if self.on_progress is not None:
            self.on_progress(prog)

    @staticmethod
    def _render_bug_section(rec: BugRecord) -> str:
        chains = ", ".join(rec.chain_links) if rec.chain_links else "None"
        ext_txt = "Initial discovery"
        if rec.extensions:
            last_ext = rec.extensions[-1]
            ext_txt = f"Round {last_ext.round_num:02d} ({last_ext.relation.value}): {last_ext.note}"
        return (
            f"### [{rec.bug_id}] {rec.title}\n"
            f"- **고유 ID**: `{rec.bug_id}`\n"
            f"- **파일 경로**: `{rec.file_path}`\n"
            f"- **함수/클래스**: `{rec.symbol}`\n"
            f"- **정확한 코드 위치**: L{rec.line_start} ~ L{rec.line_end}\n"
            f"- **근본 원인**: {rec.root_cause}\n"
            f"- **발생 조건**: {rec.trigger_condition}\n"
            f"- **재현 시나리오**: {rec.reproduction_scenario}\n"
            f"- **예상 실행 결과**: {rec.expected_outcome}\n"
            f"- **실제 영향 범위**: {rec.impact_scope}\n"
            f"- **심각도**: `{rec.severity.value}`\n"
            f"- **검증 상태**: `{rec.verification_status.value}`\n"
            f"- **수정 권장 사항**: {rec.recommended_fix}\n"
            f"- **검증 방법**: {rec.verification_method}\n"
            f"- **이전 탐구와의 관계**: {ext_txt} (Seen in rounds: {rec.seen_in_rounds}, Chain links: {chains})\n"
        )

    def _write_round_markdown(
        self,
        *,
        round_num: int,
        tier: str,
        perspective: str,
        session_uuid: str,
        manifest_sha256: str,
        input_mds: List[str],
        new_ids: List[str],
        ext_ids: List[str],
        ref_ids: List[str],
        dup_ids: List[str],
        synthesis_narrative: str,
        uncovered_files: List[str],
    ) -> Path:
        out_path = self.investigations_dir / f"{round_num:02d}.md"
        if out_path.exists():
            raise FileExistsError(f"Write-Once violation: {out_path} already exists and cannot be overwritten.")

        frontmatter = strict_json_dumps(
            {
                "round": round_num,
                "tier": tier,
                "model_id": self.provider.model_id,
                "perspective": perspective,
                "session_uuid": session_uuid,
                "source_manifest_sha256": manifest_sha256,
                "input_md_files": input_mds,
                "new_bugs": new_ids,
                "extended_bugs": ext_ids,
                "refuted_bugs": ref_ids,
                "duplicates_skipped": dup_ids,
                "generated_at": datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(),
            },
            indent=2,
        )

        sections: List[str] = [
            f"<!-- AUDIT_METADATA\n{frontmatter}\n-->\n",
            f"# Round {round_num:02d} Investigation: {perspective}\n",
            "## Round Scope & Telemetry",
            f"- **Model Tier**: `{tier}` (`{self.provider.model_id}`)",
            f"- **Stateless Session UUID**: `{session_uuid}`",
            f"- **Baseline Snapshot SHA-256**: `{manifest_sha256}`",
            f"- **Prior Markdown Inputs**: `{input_mds if input_mds else 'None (Initial Round)'}`",
            f"- **Round Summary**: New=`{len(new_ids)}`, Extended=`{len(ext_ids)}`, Refuted=`{len(ref_ids)}`, Duplicates Merged=`{len(dup_ids)}`\n",
            "## New Verified Bug Findings (`[NEW]`)",
        ]
        if new_ids:
            for bid in new_ids:
                if bid in self.ledger.bugs:
                    sections.append(self._render_bug_section(self.ledger.bugs[bid]))
        else:
            sections.append("- 이번 회차에서 신규 고유 버그는 발견되지 않았습니다.\n")

        sections.append("## Extensions of Prior Findings (`[EXTENDS]`)")
        if ext_ids:
            for bid in ext_ids:
                if bid in self.ledger.bugs:
                    sections.append(self._render_bug_section(self.ledger.bugs[bid]))
        else:
            sections.append("- 기존 버그에 대한 추가 확장 사항 없음.\n")

        sections.append("## Refutations & False Positives (`[REFUTES]`)")
        if ref_ids:
            for bid in ref_ids:
                if bid in self.ledger.bugs:
                    sections.append(self._render_bug_section(self.ledger.bugs[bid]))
        else:
            sections.append("- 반증(오탐 전환)된 기존 버그 없음.\n")

        sections.append("## Synthesis & Technical Leads for Next Round")
        sections.append(synthesis_narrative.strip() or "- 추가 분석 요약 없음.")
        sections.append("\n## Blind Spots & Uncovered Code Paths")
        if uncovered_files:
            listed = ", ".join(f"`{f}`" for f in uncovered_files[:20])
            sections.append(f"- 이번 회차 샤드 회전에서 미탐색된 파일({len(uncovered_files)}개): {listed}")
        else:
            sections.append("- 타겟 소스 스냅샷 전체 파일이 샤드에 포함됨.")

        atomic_write_text(out_path, "\n".join(sections) + "\n")
        return out_path

    def _reset_campaign_artifacts(self) -> None:
        # Preserve any unversioned existing final_report.md + ledger.json under its own project slug!
        prev_target: Optional[str] = None
        if self.manifest_path.is_file():
            try:
                prev_target = json.loads(self.manifest_path.read_text(encoding="utf-8")).get("target_root")
            except Exception:
                prev_target = None
        migrate_legacy_v1_report(self.reports_dir, self.bugs_dir / "ledger.json", target_root=prev_target)
        for md_file in self.investigations_dir.glob("*.md"):
            md_file.unlink()
        for p in (
            self.bugs_dir / "ledger.json",
            self.checkpoint_path,
            self.progress_path,
            self.audit_log_path,
            self.reports_dir / "final_report.md",
        ):
            if p.exists():
                p.unlink()
        self.ledger = BugLedger(self.bugs_dir / "ledger.json")

    @staticmethod
    def _resolve_round_tier(round_num: int, spec_tier: str, profile: Optional[str]) -> str:
        if profile == "classic_2b_3":
            return "fast_2b" if round_num <= 3 else "precision_9b"
        if profile == "precision_first":
            return "fast_2b" if round_num == 1 else "precision_9b"
        return spec_tier

    def _run_refutation_pass(
        self,
        *,
        round_num: int,
        tier_name: str,
        tier_cfg: Dict[str, Any],
        r_spec: Dict[str, Any],
        manifest_sha256: str,
        input_mds: List[str],
        ext_ids: List[str],
        ref_ids: List[str],
        known_rel_paths: List[str],
    ) -> None:
        """
        Zero-memory adversarial verification batch: sends suspected false positives & POTENTIAL
        bugs paired with their FULL enclosing AST function code to eliminate false positives.
        """
        candidates_to_audit = [
            b
            for b in sorted(
                self.ledger.bugs.values(),
                key=lambda x: (
                    0 if x.ast_guard_hints else 1,
                    0 if x.verification_status == VerificationStatus.POTENTIAL else 1,
                    x.bug_id,
                ),
            )
            if b.verification_status != VerificationStatus.FALSE_POSITIVE
            and (
                bool(b.ast_guard_hints)
                or b.verification_status in (VerificationStatus.POTENTIAL, VerificationStatus.HIGH_CONFIDENCE)
            )
        ][:16]
        if not candidates_to_audit:
            return

        ref_tpl = self.jinja.get_template("refute_audit.md.j2")
        batch_size = 4
        for idx in range(0, len(candidates_to_audit), batch_size):
            batch = candidates_to_audit[idx : idx + batch_size]
            blocks: List[str] = []
            for rec in batch:
                scope_code, live_hints = extract_full_scope_window(
                    self.snapshot_dir, rec.file_path, rec.line_start, rec.line_end
                )
                merged_hints = list(dict.fromkeys([*rec.ast_guard_hints, *live_hints]))
                blocks.append(
                    f"### {rec.bug_id}: {rec.title}\n"
                    f"- File: `{rec.file_path}` | Symbol: `{rec.symbol}` | Lines: L{rec.line_start}~L{rec.line_end}\n"
                    f"- Current Status: `{rec.verification_status.value}` | Severity: `{rec.severity.value}`\n"
                    f"- Claimed Root Cause: {rec.root_cause}\n"
                    f"- AST Guard Telemetry: {merged_hints or ['None']}\n"
                    f"```python\n{scope_code or rec.verified_code_excerpt}\n```"
                )
            prompt_text = ref_tpl.render(
                round_num=round_num,
                tier_label=tier_cfg["label"],
                refutation_batch_text="\n\n".join(blocks),
            )
            sys_prompt = (
                f"Adversarial Bug Refutation Auditor Round {round_num:02d} ({tier_cfg['label']}). "
                "Zero prior memory. Check enclosing guards strictly and output ONLY valid JSON array."
            )
            out_txt, _ = self.executor.execute_stateless(
                self.provider,
                round_num=round_num,
                stage="refutation_audit",
                shard_index=90 + (idx // batch_size),
                tier=tier_name,
                model_id=self.provider.model_id,
                perspective=r_spec["perspective"],
                system_prompt=sys_prompt,
                user_prompt=prompt_text,
                input_md_files=input_mds,
                source_manifest_sha256=manifest_sha256,
                max_tokens=int(tier_cfg.get("max_tokens", 1400)),
                temperature=0.05,
            )
            decisions = parse_candidates_from_llm(out_txt)
            for dec in decisions:
                if dec.relation not in (RelationType.REFUTES, RelationType.EXTENDS):
                    continue
                valid, excerpt, clean_dec = verify_candidate_against_snapshot(
                    dec, self.snapshot_dir, known_rel_paths
                )
                if not valid:
                    continue
                bid, outcome = self.ledger.apply_finding(
                    clean_dec, round_num=round_num, tier=tier_name, excerpt=excerpt
                )
                if outcome == RelationType.REFUTES and bid not in ref_ids:
                    ref_ids.append(bid)
                elif outcome == RelationType.EXTENDS and bid not in ext_ids:
                    ext_ids.append(bid)
            self.ledger.save()

    def run(
        self,
        *,
        target_root: Optional[Path] = None,
        selected_paths: Optional[List[str]] = None,
        max_rounds: Optional[int] = None,
        max_shards_per_round: Optional[int] = None,
        fresh: bool = False,
        profile: Optional[str] = None,
    ) -> Dict[str, Any]:
        target = Path(target_root or self.config["default_target"]).resolve()
        total_rounds = int(max_rounds or self.config.get("total_rounds", 10))
        if fresh:
            self._reset_campaign_artifacts()

        started_iso = datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat()
        t0_campaign = time.monotonic()
        scale_top = 94.0 if total_rounds == 10 else 100.0

        self._emit_progress(
            status="SCANNING",
            stage="SNAPSHOT",
            round_num=0,
            total_rounds=total_rounds,
            tier="",
            perspective="스냅샷 초기화",
            shard_done=0,
            shard_total=0,
            overall_pct=1.0,
            round_pct=0.0,
            current_action="대상 프로젝트 읽기 전용 스냅샷 및 SHA-256 매니페스트 생성 중...",
            started_at=started_iso,
            elapsed_sec=0.0,
        )

        snap_mgr = SourceSnapshotManager(
            self.snapshot_dir,
            self.manifest_path,
            include_subdirs=list(self.config.get("include_subdirs", [])),
            include_extensions=list(self.config.get("include_extensions", [".py", ".js"])),
            exclude_dirs=list(self.config.get("exclude_dirs", [])),
            exclude_files=list(self.config.get("exclude_files", [])),
        )
        manifest_sha256, file_hashes = snap_mgr.prepare_snapshot(
            target,
            force_refresh=fresh,
            selected_paths=selected_paths,
        )
        known_rel_paths = sorted(file_hashes.keys())

        self._emit_progress(
            status="SCANNING",
            stage="STATIC_PROBE",
            round_num=0,
            total_rounds=total_rounds,
            tier="",
            perspective="정적 AST / oxlint 프로브",
            shard_done=0,
            shard_total=0,
            overall_pct=2.5,
            round_pct=0.0,
            current_action=f"{len(known_rel_paths)}개 소스 파일 AST 심볼 인덱싱 및 정적 점검 중...",
            started_at=started_iso,
            elapsed_sec=time.monotonic() - t0_campaign,
        )

        ox_bin = Path(self.config["oxlint_bin"]) if self.config.get("oxlint_bin") else None
        probe = analyze_snapshot(self.snapshot_dir, known_rel_paths, oxlint_bin=ox_bin)

        checkpoint = CheckpointState(
            target_root=str(target),
            source_manifest_sha256=manifest_sha256,
            completed_rounds=[],
            current_round=1,
        )
        if not fresh and self.checkpoint_path.exists():
            checkpoint = CheckpointState(**json.loads(self.checkpoint_path.read_text(encoding="utf-8")))
            if checkpoint.source_manifest_sha256 != manifest_sha256:
                raise RuntimeError("Target snapshot changed; use --fresh to start a clean 10-round campaign.")

        visited_windows: Set[Tuple[str, int]] = {
            (str(pair[0]), int(pair[1]))
            for pair in (checkpoint.visited_windows or [])
            if isinstance(pair, (list, tuple)) and len(pair) == 2
        }
        active_profile = profile or self.config.get("default_profile")
        refute_rounds = {2, 4, 9}

        shard_tpl = self.jinja.get_template("shard_hunt.md.j2")
        budget_cfg = self.config.get("context_budget", {})
        shard_cap = int(max_shards_per_round or budget_cfg.get("max_shards_per_round_default", 12))
        max_prior_chars = int(budget_cfg.get("max_prior_md_chars", 12000))

        rounds_list = [r for r in self.rounds_spec["rounds"] if int(r["round"]) <= total_rounds]
        try:
            for r_spec in rounds_list:
                round_num = int(r_spec["round"])
                md_target = self.investigations_dir / f"{round_num:02d}.md"
                if round_num in checkpoint.completed_rounds and md_target.exists():
                    continue

                ok, err = snap_mgr.verify_integrity()
                if not ok:
                    raise RuntimeError(f"Baseline snapshot integrity check failed before Round {round_num:02d}: {err}")

                tier_name = self._resolve_round_tier(round_num, str(r_spec["tier"]), active_profile)
                tier_cfg = self.config["tiers"][tier_name]
                base_round_pct = 3.0 + ((round_num - 1) / max(1, total_rounds)) * (scale_top - 3.0)
                elapsed_now = time.monotonic() - t0_campaign
                self._emit_progress(
                    status="SCANNING",
                    stage="BOOTING_TIER",
                    round_num=round_num,
                    total_rounds=total_rounds,
                    tier=tier_name,
                    perspective=r_spec["perspective"],
                    shard_done=0,
                    shard_total=0,
                    overall_pct=base_round_pct,
                    round_pct=0.0,
                    current_action=f"Round {round_num:02d} 모델 티어({tier_cfg['label']}) 준비/로딩 중...",
                    started_at=started_iso,
                    elapsed_sec=elapsed_now,
                )
                self.provider.ensure_tier(tier_name, tier_cfg)

                shard_chars_limit = int(
                    budget_cfg.get(
                        "max_source_chars_per_shard_2b" if tier_name == "fast_2b" else "max_source_chars_per_shard_9b",
                        10000,
                    )
                )
                prioritized = sorted({b.file_path for b in self.ledger.bugs.values()})
                shards = build_source_shards(
                    self.snapshot_dir,
                    probe["summaries"],
                    max_chars_per_shard=shard_chars_limit,
                    max_shards=shard_cap,
                    rotation_offset=round_num - 1,
                    prioritize_files=prioritized if round_num >= 2 else None,
                    visited_windows=visited_windows,
                )
                covered_files = {f for s in shards for f in s.files}
                for s in shards:
                    visited_windows.update(s.window_keys)
                uncovered_files = [f for f in known_rel_paths if f not in covered_files]
                prior_ctx, input_mds = self._build_prior_context(round_num, max_prior_chars)

                new_ids: List[str] = []
                ext_ids: List[str] = []
                ref_ids: List[str] = []
                dup_ids: List[str] = []

                total_sh = max(1, len(shards))
                for s_idx, shard in enumerate(shards, 1):
                    elapsed_now = time.monotonic() - t0_campaign
                    round_frac = (s_idx - 1) / (total_sh + 0.5)
                    overall_now = 3.0 + (((round_num - 1) + round_frac) / max(1, total_rounds)) * (scale_top - 3.0)
                    eta_now = (elapsed_now * (100.0 - overall_now) / max(1.0, overall_now - 3.0)) if overall_now > 6.0 else None
                    first_file = shard.files[0] if shard.files else "-"
                    extra_cnt = max(0, len(shard.files) - 1)
                    self._emit_progress(
                        status="SCANNING",
                        stage="SHARD_SCAN",
                        round_num=round_num,
                        total_rounds=total_rounds,
                        tier=tier_name,
                        perspective=r_spec["perspective"],
                        shard_done=s_idx - 1,
                        shard_total=len(shards),
                        overall_pct=overall_now,
                        round_pct=(round_frac * 100.0),
                        current_action=f"Round {round_num:02d} 샤드 {s_idx}/{len(shards)} 분석 중 ({first_file}" + (f" 외 {extra_cnt}개)" if extra_cnt else ")"),
                        current_files=shard.files[:8],
                        started_at=started_iso,
                        elapsed_sec=elapsed_now,
                        eta_sec=eta_now,
                    )
                    prompt_text = shard_tpl.render(
                        round_num=round_num,
                        perspective=r_spec["perspective"],
                        tier_label=tier_cfg["label"],
                        focus_areas=r_spec["focus_areas"],
                        mode=r_spec["mode"],
                        oxlint_summary=probe["oxlint_summary"][:900] if s_idx == 1 else "",
                        prior_context=prior_ctx,
                        shard_index=s_idx,
                        shard_total=len(shards),
                        shard_text=shard.rendered_text,
                    )
                    sys_prompt = (
                        f"Autonomous Deep Bug Hunting Engine Round {round_num:02d} ({tier_cfg['label']}). "
                        "Zero prior conversation memory. Output ONLY valid verified JSON bug array."
                    )
                    out_txt, audit = self.executor.execute_stateless(
                        self.provider,
                        round_num=round_num,
                        stage="shard_scan",
                        shard_index=s_idx,
                        tier=tier_name,
                        model_id=self.provider.model_id,
                        perspective=r_spec["perspective"],
                        system_prompt=sys_prompt,
                        user_prompt=prompt_text,
                        input_md_files=input_mds,
                        source_manifest_sha256=manifest_sha256,
                        max_tokens=int(tier_cfg.get("max_tokens", 1200)),
                        temperature=float(tier_cfg.get("temperature", 0.1)),
                    )
                    candidates = parse_candidates_from_llm(out_txt)
                    for cand in candidates:
                        valid, excerpt, clean_cand = verify_candidate_against_snapshot(
                            cand, self.snapshot_dir, known_rel_paths
                        )
                        if not valid:
                            continue
                        bid, rel_outcome = self.ledger.apply_finding(
                            clean_cand, round_num=round_num, tier=tier_name, excerpt=excerpt
                        )
                        if rel_outcome == RelationType.NEW and bid not in new_ids:
                            new_ids.append(bid)
                        elif rel_outcome == RelationType.EXTENDS and bid not in ext_ids:
                            ext_ids.append(bid)
                        elif rel_outcome == RelationType.REFUTES and bid not in ref_ids:
                            ref_ids.append(bid)
                        elif rel_outcome == RelationType.DUPLICATE and bid not in dup_ids:
                            dup_ids.append(bid)
                    self.ledger.save()

                if (r_spec.get("mode") == "expand_and_refute" or round_num in refute_rounds) and self.ledger.bugs:
                    self._run_refutation_pass(
                        round_num=round_num,
                        tier_name=tier_name,
                        tier_cfg=tier_cfg,
                        r_spec=r_spec,
                        manifest_sha256=manifest_sha256,
                        input_mds=input_mds,
                        ext_ids=ext_ids,
                        ref_ids=ref_ids,
                        known_rel_paths=known_rel_paths,
                    )

                # Independent round-synthesis stateless call creating canonical NN.md audit record
                elapsed_now = time.monotonic() - t0_campaign
                synth_pct = 3.0 + (((round_num - 1) + (len(shards) / (max(1, len(shards)) + 0.5))) / max(1, total_rounds)) * (scale_top - 3.0)
                self._emit_progress(
                    status="SCANNING",
                    stage="ROUND_SYNTHESIS",
                    round_num=round_num,
                    total_rounds=total_rounds,
                    tier=tier_name,
                    perspective=r_spec["perspective"],
                    shard_done=len(shards),
                    shard_total=len(shards),
                    overall_pct=synth_pct,
                    round_pct=92.0,
                    current_action=f"Round {round_num:02d} 독립 검증 종합 및 {round_num:02d}.md 저장 중...",
                    started_at=started_iso,
                    elapsed_sec=elapsed_now,
                )
                round_bugs_summary = strict_json_dumps(
                    {
                        "new": new_ids,
                        "extended": ext_ids,
                        "refuted": ref_ids,
                        "bugs": [
                            self.ledger.bugs[b].model_dump(mode="json")
                            for b in list(dict.fromkeys(new_ids + ext_ids + ref_ids))
                            if b in self.ledger.bugs
                        ],
                    },
                    indent=2,
                )
                synth_user = (
                    f"Round {round_num:02d} ({r_spec['perspective']}) 검증 요약 및 다음 회차 탐구 단서(Leads)를 "
                    "한국어 Markdown 불릿 5줄 이내로 작성하라. 추측은 금지한다.\n\n"
                    f"Verified Findings This Round:\n{round_bugs_summary[:10000]}\n\n"
                    f"Uncovered Files Count: {len(uncovered_files)}"
                )
                synth_txt, synth_audit = self.executor.execute_stateless(
                    self.provider,
                    round_num=round_num,
                    stage="round_synthesis",
                    shard_index=0,
                    tier=tier_name,
                    model_id=self.provider.model_id,
                    perspective=r_spec["perspective"],
                    system_prompt="Concise technical bug synthesis editor. Output Korean Markdown bullets only.",
                    user_prompt=synth_user,
                    input_md_files=input_mds,
                    source_manifest_sha256=manifest_sha256,
                    max_tokens=450,
                    temperature=0.05,
                )

                self._write_round_markdown(
                    round_num=round_num,
                    tier=tier_name,
                    perspective=r_spec["perspective"],
                    session_uuid=synth_audit.session_uuid,
                    manifest_sha256=manifest_sha256,
                    input_mds=input_mds,
                    new_ids=new_ids,
                    ext_ids=ext_ids,
                    ref_ids=ref_ids,
                    dup_ids=dup_ids,
                    synthesis_narrative=synth_txt,
                    uncovered_files=uncovered_files,
                )

                if round_num not in checkpoint.completed_rounds:
                    checkpoint.completed_rounds.append(round_num)
                checkpoint.current_round = round_num + 1
                checkpoint.visited_windows = [[fp, int(wi)] for fp, wi in sorted(visited_windows)]
                checkpoint.updated_at = datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat()
                atomic_write_json(self.checkpoint_path, checkpoint.model_dump(mode="json"))

                done_pct = 3.0 + (round_num / max(1, total_rounds)) * (scale_top - 3.0)
                elapsed_now = time.monotonic() - t0_campaign
                eta_now = (elapsed_now * (100.0 - done_pct) / max(1.0, done_pct - 3.0)) if done_pct > 6.0 and round_num < total_rounds else 0.0
                self._emit_progress(
                    status="ROUND_COMPLETED" if total_rounds == 10 else ("COMPLETED" if round_num == total_rounds else "ROUND_COMPLETED"),
                    stage="ROUND_COMPLETED" if round_num < total_rounds or total_rounds == 10 else "COMPLETED",
                    round_num=round_num,
                    total_rounds=total_rounds,
                    tier=tier_name,
                    perspective=r_spec["perspective"],
                    shard_done=len(shards),
                    shard_total=len(shards),
                    overall_pct=done_pct,
                    round_pct=100.0,
                    current_action=f"Round {round_num:02d} 완료 ({round_num:02d}.md 기록 완료)",
                    session_uuid=synth_audit.session_uuid,
                    started_at=started_iso,
                    elapsed_sec=elapsed_now,
                    eta_sec=eta_now,
                )
        except Exception as exc:
            self._emit_progress(
                status="FAILED",
                stage="FAILED",
                round_num=checkpoint.current_round,
                total_rounds=total_rounds,
                tier="",
                perspective="실행 오류",
                shard_done=0,
                shard_total=0,
                overall_pct=0.0,
                round_pct=0.0,
                current_action=f"실행 중단 ({exc})",
                started_at=started_iso,
                elapsed_sec=time.monotonic() - t0_campaign,
            )
            raise
        finally:
            self.provider.close()

        return {
            "target": str(target),
            "manifest_sha256": manifest_sha256,
            "completed_rounds": checkpoint.completed_rounds,
            "ledger_stats": self.ledger.summary_stats(),
        }
