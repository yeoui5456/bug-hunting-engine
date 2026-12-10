"""Tests for zero-memory isolation, tiered execution, ledger dedup, resume, and 10-round gate."""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from engine.isolation import strip_thinking_blocks, verify_10_round_isolation_gate
from engine.orchestrator import BugHuntingOrchestrator
from engine.providers import MockStatelessProvider
from engine.reporter import FinalReportSynthesizer


def _setup_workspace(tmp_path: Path) -> tuple[Path, Path, dict, dict]:
    target = tmp_path / "sample_repo"
    (target / "src").mkdir(parents=True)
    (target / "src" / "calc.py").write_text(
        "\n".join(
            [
                "def divide_pct(a: float, b: float) -> float:",
                "    return (a / b) * 100.0",
                "",
                "def risky_loader(path_str: str):",
                "    try:",
                "        return open(path_str, 'r').read()",
                "    except Exception:",
                "        pass",
            ]
        ),
        encoding="utf-8",
    )

    eng_dir = tmp_path / "engine_ws"
    eng_dir.mkdir(parents=True)
    shutil.copytree(ENGINE_ROOT / "prompts", eng_dir / "prompts")

    cfg = json.loads((ENGINE_ROOT / "config" / "engine_config.json").read_text(encoding="utf-8"))
    cfg["default_target"] = str(target)
    cfg["include_subdirs"] = ["src"]
    cfg["oxlint_bin"] = ""
    rounds_spec = json.loads((ENGINE_ROOT / "config" / "rounds_spec.json").read_text(encoding="utf-8"))
    return eng_dir, target, cfg, rounds_spec


def _mock_responder(rec: dict) -> str:
    usr = rec["messages"][1]["content"]
    if "Final Bug Analysis Report" in usr or "Independent 11th synthesis" in rec["messages"][0]["content"] or "Synthesizer" in rec["messages"][0]["content"]:
        return (
            "## 7. 재현 가능성 및 검증 상태\n- CONFIRMED 및 HIGH CONFIDENCE 위주 검증 요약.\n\n"
            "## 8. 버그 간 연쇄 관계\n- `BUG-001`과 `BUG-002` 연쇄 영향 분석.\n\n"
            "## 9. 보안 및 안정성 위험\n- ZeroDivision 및 예외 은폐 위험.\n\n"
            "## 10. 코드 수정 권장 사항\n- 분모 0 방어 및 명시적 예외 로깅.\n\n"
            "## 11. 테스트 시나리오 및 검증 코드\n- `pytest` 경계값 테스트 추가.\n\n"
            "## 12. 탐구 과정에서 발견된 분석 사각지대\n- 외부 네트워크 입력 경계 추가 검토 필요.\n\n"
            "## 13. 최종 종합 평가\n- 10회 독립 탐구 결과 핵심 결함 식별 완료."
        )
    if "검증 요약 및 다음 회차 탐구 단서" in usr:
        return "<think>secret internal cot MUST be stripped</think>\n- 다음 회차는 예외 전파 경로를 검증하라."
    if "Round 01" in rec["messages"][0]["content"]:
        return json.dumps(
            [
                {
                    "relation": "NEW",
                    "title": "0으로 나누기 미방어",
                    "file_path": "src/calc.py",
                    "symbol": "divide_pct",
                    "line_start": 1,
                    "line_end": 2,
                    "root_cause": "b == 0 체크 없이 나눗셈 수행",
                    "trigger_condition": "b = 0.0 입력",
                    "severity": "HIGH",
                    "verification_status": "HIGH CONFIDENCE",
                },
                {
                    "relation": "NEW",
                    "title": "존재하지 않는 환각 버그",
                    "file_path": "src/nonexistent_hallucination.py",
                    "symbol": "fake_fn",
                    "line_start": 99,
                    "line_end": 100,
                    "root_cause": "환각",
                    "severity": "CRITICAL",
                },
            ],
            ensure_ascii=False,
        )
    if "Round 02" in rec["messages"][0]["content"]:
        return "<think>cot leak test</think>\n```json\n" + json.dumps(
            [
                {
                    "relation": "DUPLICATE",
                    "title": "0으로 나누기 미방어",
                    "file_path": "src/calc.py",
                    "symbol": "divide_pct",
                    "line_start": 1,
                    "line_end": 2,
                    "root_cause": "b == 0 체크 없이 나눗셈 수행",
                    "trigger_condition": "b = 0.0 입력",
                    "severity": "HIGH",
                    "verification_status": "HIGH CONFIDENCE",
                },
                {
                    "relation": "NEW",
                    "title": "파일 핸들 누수 및 silent except pass",
                    "file_path": "src/calc.py",
                    "symbol": "risky_loader",
                    "line_start": 4,
                    "line_end": 8,
                    "root_cause": "with 문 미사용 및 except Exception: pass 로 오류 은폐",
                    "severity": "MEDIUM",
                    "verification_status": "HIGH CONFIDENCE",
                },
            ],
            ensure_ascii=False,
        ) + "\n```"
    if "Round 04" in rec["messages"][0]["content"]:
        return json.dumps(
            [
                {
                    "relation": "EXTENDS",
                    "target_bug_id": "BUG-001",
                    "title": "0으로 나누기 미방어 (NaN/Inf 전파)",
                    "file_path": "src/calc.py",
                    "symbol": "divide_pct",
                    "line_start": 1,
                    "line_end": 2,
                    "root_cause": "b == 0 예외뿐 아니라 b=NaN 입력 시 JSON 직렬화 붕괴 유발",
                    "trigger_condition": "b=0.0 또는 b=float('nan') 전달",
                    "impact_scope": "JSON API 응답 전체 장애",
                    "severity": "CRITICAL",
                    "verification_status": "CONFIRMED",
                    "relation_note": "9B 정밀 감사로 CRITICAL 승격 및 NaN 연쇄 영향 확장",
                }
            ],
            ensure_ascii=False,
        )
    return "[]"


def test_strip_thinking_blocks():
    assert strip_thinking_blocks("<think>abc\n123</think>Real finding") == "Real finding"
    assert strip_thinking_blocks("Header<thought>secret</thought>Tail") == "HeaderTail"


def test_shrink_messages_preserves_head_and_schema():
    from engine.providers import LlamaServerLocalProvider
    big_usr = "HEAD_GOAL\n" + ("code = 1\n" * 1500) + "\nSCHEMA_TAIL: []"
    msgs = [{"role": "system", "content": "sys"}, {"role": "user", "content": big_usr}]
    trimmed = LlamaServerLocalProvider._shrink_messages_for_context(msgs, 2000)
    out_usr = trimmed[1]["content"]
    assert out_usr.startswith("HEAD_GOAL")
    assert out_usr.endswith("SCHEMA_TAIL: []")
    assert len(out_usr) < 2200


def test_10_round_e2e_isolation_tier_dedup_and_resume(tmp_path: Path):
    eng_dir, target, cfg, rounds_spec = _setup_workspace(tmp_path)
    mock = MockStatelessProvider(responder=_mock_responder)

    # Phase 1: Stop after Round 3 (precision_first: R01=fast_2b, R02..R03=precision_9b) -> final report gate MUST fail
    orch = BugHuntingOrchestrator(eng_dir, cfg, rounds_spec, mock)
    orch.run(target_root=target, max_rounds=3, max_shards_per_round=2, fresh=True)
    assert any(c["tier"] == "fast_2b" for c in mock.call_history)
    assert any(c["tier"] == "precision_9b" for c in mock.call_history)
    r01_bytes_before = (eng_dir / "investigations" / "01.md").read_bytes()

    reporter = FinalReportSynthesizer(eng_dir, cfg, rounds_spec, mock)
    with pytest.raises(RuntimeError, match="10-Round Isolation Gate failed"):
        reporter.generate_final_report(total_rounds=10)

    # Phase 2: Resume through Round 10 -> write-once preserves 01.md
    summary = orch.run(target_root=target, max_rounds=10, max_shards_per_round=2, fresh=False)
    assert summary["completed_rounds"] == list(range(1, 11))
    assert (eng_dir / "investigations" / "01.md").read_bytes() == r01_bytes_before

    # Verify tier assignments across rounds & zero CoT leakage
    for r in range(1, 11):
        md = eng_dir / "investigations" / f"{r:02d}.md"
        txt = md.read_text(encoding="utf-8")
        assert "<think>" not in txt.lower()
        assert "secret internal cot" not in txt.lower()
        expected_tier = "fast_2b" if r == 1 else "precision_9b"
        assert f"`{expected_tier}`" in txt

    # Every call strictly passed 2 stateless messages and cache_prompt=False
    for call in mock.call_history:
        assert len(call["messages"]) == 2
        assert call["cache_prompt"] is False

    # Deduplication + Hallucination filter verification: only BUG-001 (upgraded CRITICAL) and BUG-002
    assert sorted(orch.ledger.bugs.keys()) == ["BUG-001", "BUG-002"]
    assert orch.ledger.bugs["BUG-001"].severity.value == "CRITICAL"
    assert orch.ledger.duplicates_merged >= 1

    # Phase 3: Final synthesis uses synthesis_36b after 10-round gate passes
    ok, msg = verify_10_round_isolation_gate(
        eng_dir / "state" / "session_audit_log.jsonl",
        eng_dir / "investigations",
        summary["manifest_sha256"],
    )
    assert ok, msg

    report_path = reporter.generate_final_report(total_rounds=10)
    assert report_path.exists()
    report_txt = report_path.read_text(encoding="utf-8")
    for sec_num in range(1, 14):
        assert f"## {sec_num}." in report_txt
    assert mock.call_history[-1]["tier"] == "synthesis_36b"
