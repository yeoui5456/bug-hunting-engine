"""Tests for v2.0 upgrades: AST sliding windows, guard detection, zero-memory refutation, and v1/v2/v3 report versioning."""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from engine.orchestrator import BugHuntingOrchestrator
from engine.providers import LlamaServerLocalProvider, MockStatelessProvider
from engine.reporter import FinalReportSynthesizer, list_report_versions
from engine.static_probe import analyze_snapshot, build_source_shards
from engine.verifier import verify_candidate_against_snapshot


def test_ast_sliding_windows_cover_deep_lines_without_truncation(tmp_path: Path):
    snap = tmp_path / "snap"
    (snap / "src").mkdir(parents=True)
    # Construct a 320-line Python module where the bug sits at line 295 (previously blind after L220)
    lines = [f"def helper_{i}():\n    return {i}\n" for i in range(145)]
    lines.append("def deep_target():\n    x = 1 / 0\n    return x\n")
    deep_file = snap / "src" / "deep_mod.py"
    deep_file.write_text("\n".join(lines), encoding="utf-8")

    probe = analyze_snapshot(snap, ["src/deep_mod.py"])
    visited: set[tuple[str, int]] = set()
    s1 = build_source_shards(snap, probe["summaries"], max_chars_per_shard=12000, max_shards=1, visited_windows=visited)
    for sh in s1:
        visited.update(sh.window_keys)
    s2 = build_source_shards(snap, probe["summaries"], max_chars_per_shard=12000, max_shards=1, visited_windows=visited)
    combined = "\n".join(sh.rendered_text for sh in (s1 + s2))
    assert "deep_target" in combined
    assert "x = 1 / 0" in combined


def test_verifier_detects_ast_guards_and_refutation_flips_false_positive(tmp_path: Path):
    target = tmp_path / "repo"
    (target / "src").mkdir(parents=True)
    (target / "src" / "guarded.py").write_text(
        "\n".join(
            [
                "from pathlib import Path",
                "def safe_reader(p: str) -> str:",
                "    fp = Path(p)",
                "    if not fp.exists():",
                "        return ''",
                "    try:",
                "        return fp.read_text(encoding='utf-8')",
                "    except OSError as exc:",
                "        return str(exc)",
            ]
        ),
        encoding="utf-8",
    )

    eng_dir = tmp_path / "eng"
    eng_dir.mkdir(parents=True)
    shutil.copytree(ENGINE_ROOT / "prompts", eng_dir / "prompts")
    cfg = json.loads((ENGINE_ROOT / "config" / "engine_config.json").read_text(encoding="utf-8"))
    cfg["default_target"] = str(target)
    cfg["include_subdirs"] = ["src"]
    cfg["oxlint_bin"] = ""
    rounds_spec = json.loads((ENGINE_ROOT / "config" / "rounds_spec.json").read_text(encoding="utf-8"))

    # Direct verifier sanity check
    from engine.models import RawCandidateFinding, Severity, VerificationStatus
    cand = RawCandidateFinding(
        title="예외 처리 및 파일 존재 확인 누락",
        file_path="src/guarded.py",
        symbol="safe_reader",
        line_start=6,
        line_end=7,
        root_cause="try/except 및 exists() 없이 read_text 호출",
        severity=Severity.HIGH,
        verification_status=VerificationStatus.CONFIRMED,
    )
    ok, excerpt, checked = verify_candidate_against_snapshot(cand, target, ["src/guarded.py"])
    assert ok
    assert any("enclosing try/except" in h for h in checked.ast_guard_hints)
    assert any("path existence guard" in h for h in checked.ast_guard_hints)
    assert "except OSError" in excerpt
    assert checked.verification_status == VerificationStatus.POTENTIAL

    def _mock_refute(rec: dict) -> str:
        sys_p = rec["messages"][0]["content"]
        usr_p = rec["messages"][1]["content"]
        if "Adversarial Bug Refutation Auditor" in sys_p:
            return "<think>cot hidden</think>" + json.dumps(
                [
                    {
                        "relation": "REFUTES",
                        "target_bug_id": "BUG-001",
                        "title": "BUG-001",
                        "file_path": "src/guarded.py",
                        "symbol": "safe_reader",
                        "line_start": 4,
                        "line_end": 9,
                        "root_cause": "이미 L4 exists() 가드와 L6~9 try/except OSError 존재",
                        "severity": "HIGH",
                        "verification_status": "FALSE POSITIVE",
                        "relation_note": "AST 가드 확인됨 (FALSE POSITIVE)",
                    }
                ],
                ensure_ascii=False,
            )
        if "Round 01" in sys_p and "shard_hunt" not in usr_p and "검증 요약" in usr_p:
            return "- Round summary."
        if "검증 요약" in usr_p:
            return "- Summary ok."
        if "Round 01" in sys_p:
            return json.dumps(
                [
                    {
                        "relation": "NEW",
                        "title": "예외 처리 누락 의심",
                        "file_path": "src/guarded.py",
                        "symbol": "safe_reader",
                        "line_start": 6,
                        "line_end": 7,
                        "root_cause": "try/except 없이 read_text 호출",
                        "severity": "HIGH",
                        "verification_status": "CONFIRMED",
                    }
                ],
                ensure_ascii=False,
            )
        if "Synthesizer" in sys_p:
            assert "BUG-001" in usr_p
            return "## 7. 재현 가능성\n- verified.\n## 8. 연쇄\n- none.\n## 9. 위험\n- low.\n## 10. 권장\n- none.\n## 11. 테스트\n- ok.\n## 12. 사각지대\n- none.\n## 13. 종합\n- clean."
        return "[]"

    mock = MockStatelessProvider(responder=_mock_refute)
    orch = BugHuntingOrchestrator(eng_dir, cfg, rounds_spec, mock)
    orch.run(target_root=target, max_rounds=10, max_shards_per_round=1, fresh=True, profile="precision_first")

    # Round 02 adversarial refutation should have flipped BUG-001 to FALSE POSITIVE!
    assert orch.ledger.bugs["BUG-001"].verification_status == VerificationStatus.FALSE_POSITIVE
    assert orch.ledger.summary_stats()["false_positives"] == 1

    # Also test v1 -> v2 -> v3 report version increment without losing previous versions!
    synth = FinalReportSynthesizer(eng_dir, cfg, rounds_spec, mock)
    p1 = synth.generate_final_report(total_rounds=10)
    assert p1.name == "final_report_v1.md"

    # Simulate new v2 run with fresh=True -> v1 must stay intact and v2/v3 increment
    orch.run(target_root=target, max_rounds=10, max_shards_per_round=1, fresh=True, profile="classic_2b_3")
    p2 = synth.generate_final_report(total_rounds=10)
    assert p2.name == "final_report_v2.md"
    assert "v2` vs `v1" in p2.read_text(encoding="utf-8")

    p3 = synth.generate_final_report(total_rounds=10)
    assert p3.name == "final_report_v3.md"
    versions = [v for v, _ in list_report_versions(eng_dir / "reports")]
    assert versions == [1, 2, 3]


def test_shrink_messages_preserves_shard_over_prior_context():
    usr = (
        "HEADER\n"
        "<!-- TRIM_PRIOR_START -->\n"
        + ("OLD_MD_NOISE " * 800)
        + "\n<!-- TRIM_PRIOR_END -->\n"
        "## Source Code Shard (1/1)\nIMPORTANT_TARGET_CODE\n```\n[]\n```"
    )
    msgs = [{"role": "system", "content": "sys"}, {"role": "user", "content": usr}]
    out = LlamaServerLocalProvider._shrink_messages_for_context(msgs, 1000)[1]["content"]
    assert "IMPORTANT_TARGET_CODE" in out
    assert len(out) < 1200


def test_cross_project_report_versions_stay_isolated(tmp_path: Path):
    target_alpha = tmp_path / "repo_alpha"
    (target_alpha / "src").mkdir(parents=True)
    (target_alpha / "src" / "q.py").write_text("x = 1\n", encoding="utf-8")

    target_beta = tmp_path / "repo_beta"
    (target_beta / "cogs").mkdir(parents=True)
    (target_beta / "cogs" / "bot.py").write_text("y = 2\n", encoding="utf-8")

    eng_dir = tmp_path / "eng"
    eng_dir.mkdir(parents=True)
    shutil.copytree(ENGINE_ROOT / "prompts", eng_dir / "prompts")
    cfg = json.loads((ENGINE_ROOT / "config" / "engine_config.json").read_text(encoding="utf-8"))
    cfg["default_target"] = str(target_alpha)
    cfg["include_subdirs"] = ["src", "cogs"]
    cfg["oxlint_bin"] = ""
    rounds_spec = json.loads((ENGINE_ROOT / "config" / "rounds_spec.json").read_text(encoding="utf-8"))

    def _mock_resp(rec):
        sys_p = rec["messages"][0]["content"]
        if "Synthesizer" in sys_p:
            return "## 7. 재현 가능성\n- ok.\n## 8. 연쇄\n- none.\n## 9. 위험\n- low.\n## 10. 권장\n- none.\n## 11. 테스트\n- ok.\n## 12. 사각지대\n- none.\n## 13. 종합\n- clean."
        return "[]"

    mock = MockStatelessProvider(responder=_mock_resp)
    orch = BugHuntingOrchestrator(eng_dir, cfg, rounds_spec, mock)
    synth = FinalReportSynthesizer(eng_dir, cfg, rounds_spec, mock)

    # Project A (repo_alpha) runs v1 -> v2
    orch.run(target_root=target_alpha, max_rounds=10, max_shards_per_round=1, fresh=True, profile="precision_first")
    qa1 = synth.generate_final_report(total_rounds=10)
    qa2 = synth.generate_final_report(total_rounds=10)
    assert qa1.parent.name == "repo_alpha" and qa1.name == "final_report_v1.md"
    assert qa2.parent.name == "repo_alpha" and qa2.name == "final_report_v2.md"

    # Switching to Project B (repo_beta) MUST start fresh at v1 without comparing against repo_alpha
    orch.run(target_root=target_beta, max_rounds=10, max_shards_per_round=1, fresh=True, profile="precision_first")
    nb1 = synth.generate_final_report(total_rounds=10)
    assert nb1.parent.name == "repo_beta"
    assert nb1.name == "final_report_v1.md"
    nb_txt = nb1.read_text(encoding="utf-8")
    assert "이전 버전 (`v2`)" not in nb_txt
    assert "## 0. 버전 비교" not in nb_txt
    assert [v for v, _ in list_report_versions(eng_dir / "reports", project_slug="repo_alpha")] == [1, 2]
    assert [v for v, _ in list_report_versions(eng_dir / "reports", project_slug="repo_beta")] == [1]
