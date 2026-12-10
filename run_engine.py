"""CLI entrypoint for Autonomous Deep Bug Hunting Engine."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from engine.models import strict_json_dumps
from engine.orchestrator import BugHuntingOrchestrator
from engine.providers import (
    AnthropicClaudeProvider,
    BaseStatelessProvider,
    GeminiAPIProvider,
    LlamaServerLocalProvider,
    MockStatelessProvider,
    OpenAICompatibleProvider,
    load_env_file,
    resolve_llama_server_binary,
)
from engine.reporter import FinalReportSynthesizer


def build_provider(args: argparse.Namespace, cfg: dict) -> BaseStatelessProvider:
    mode = "mock" if getattr(args, "mock", False) else str(getattr(args, "provider", None) or cfg.get("default_provider") or "auto").lower()
    if mode == "claude":
        mode = "anthropic"

    api_cfg = cfg.get("api_providers") or {}
    oai_cfg = api_cfg.get("openai") or cfg.get("openai_compatible") or {}
    ant_cfg = api_cfg.get("anthropic") or {}
    gem_cfg = api_cfg.get("gemini") or {}

    env_oai_base = os.environ.get("OPENAI_BASE_URL", "").strip()
    env_oai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    env_ant_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    env_gem_key = (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()

    if mode == "auto":
        if getattr(args, "api_base", None) or env_oai_base or env_oai_key:
            mode = "openai"
        elif env_ant_key:
            mode = "anthropic"
        elif env_gem_key:
            mode = "gemini"
        elif resolve_llama_server_binary(cfg.get("llama_server_exe")) is not None:
            mode = "llama"
        else:
            raise RuntimeError(
                "No LLM backend configured. Set one of ANTHROPIC_API_KEY, GEMINI_API_KEY, OPENAI_API_KEY/OPENAI_BASE_URL, "
                "configure local llama-server, or pass `--mock`."
            )

    api_model_override = (getattr(args, "api_model", None) or "").strip() or None

    if mode == "mock":
        return MockStatelessProvider()

    if mode == "anthropic":
        return AnthropicClaudeProvider(
            api_key=env_ant_key,
            base_url=str(getattr(args, "api_base", None) or os.environ.get("ANTHROPIC_BASE_URL") or ant_cfg.get("base_url") or "https://api.anthropic.com"),
            model_id=str(os.environ.get("ANTHROPIC_MODEL") or ant_cfg.get("model") or "claude-sonnet-4-5"),
            tier_models=ant_cfg.get("tier_models"),
            override_model=api_model_override or os.environ.get("ANTHROPIC_MODEL", "").strip() or None,
            ctx_size=int(ant_cfg.get("ctx_size", 100000)),
            request_timeout_sec=float(ant_cfg.get("request_timeout_sec", 120)),
            max_retries=int(ant_cfg.get("max_retries", 3)),
        )

    if mode == "gemini":
        return GeminiAPIProvider(
            api_key=env_gem_key,
            base_url=str(getattr(args, "api_base", None) or os.environ.get("GEMINI_BASE_URL") or gem_cfg.get("base_url") or "https://generativelanguage.googleapis.com"),
            model_id=str(os.environ.get("GEMINI_MODEL") or gem_cfg.get("model") or "gemini-2.5-flash"),
            tier_models=gem_cfg.get("tier_models"),
            override_model=api_model_override or os.environ.get("GEMINI_MODEL", "").strip() or None,
            ctx_size=int(gem_cfg.get("ctx_size", 128000)),
            request_timeout_sec=float(gem_cfg.get("request_timeout_sec", 120)),
            max_retries=int(gem_cfg.get("max_retries", 3)),
        )

    if mode == "openai":
        base_url = getattr(args, "api_base", None) or env_oai_base or oai_cfg.get("base_url") or "https://api.openai.com/v1"
        env_oai_model = os.environ.get("OPENAI_MODEL", "").strip() or None
        return OpenAICompatibleProvider(
            base_url=str(base_url),
            api_key=env_oai_key,
            model_id=str(env_oai_model or oai_cfg.get("model") or "gpt-4o-mini"),
            tier_models=oai_cfg.get("tier_models"),
            override_model=api_model_override or env_oai_model,
            ctx_size=int(oai_cfg.get("ctx_size", 32768)),
            request_timeout_sec=float(oai_cfg.get("request_timeout_sec", 120)),
            max_retries=int(oai_cfg.get("max_retries", 3)),
        )

    return LlamaServerLocalProvider(
        llama_server_exe=cfg.get("llama_server_exe"),
        log_dir=BASE_DIR / "state" / "logs",
    )


def main() -> int:
    load_env_file(BASE_DIR / ".env")
    parser = argparse.ArgumentParser(description="10-Round Memory-Isolated Autonomous Deep Bug Hunting Engine")
    parser.add_argument("--target", type=str, default=None, help="Target repository path (defaults to engine_config.json)")
    parser.add_argument("--selected-paths-file", type=str, default=None, help="JSON file of selected relative paths/dirs")
    parser.add_argument("--rounds", type=int, default=10, help="Number of hunting rounds (1..10)")
    parser.add_argument("--shards", type=int, default=None, help="Max source shards per round")
    parser.add_argument("--profile", type=str, default=None, choices=("precision_first", "classic_2b_3"), help="Tier allocation profile")
    parser.add_argument(
        "--provider",
        type=str,
        default="auto",
        choices=("auto", "llama", "openai", "anthropic", "claude", "gemini", "mock"),
        help="LLM backend: local llama-server, OpenAI/Ollama, Anthropic Claude, Google Gemini, or mock",
    )
    parser.add_argument("--api-base", type=str, default=None, help="Custom API base URL override")
    parser.add_argument("--api-model", type=str, default=None, help="Model override for remote API backend")
    parser.add_argument("--fresh", action="store_true", help="Reset snapshot and checkpoint for a fresh campaign")
    parser.add_argument("--mock", action="store_true", help="Run with offline MockStatelessProvider for verification")
    parser.add_argument("--report-only", action="store_true", help="Run FinalReportSynthesizer only after 10 rounds complete")
    args = parser.parse_args()

    cfg = json.loads((BASE_DIR / "config" / "engine_config.json").read_text(encoding="utf-8"))
    rounds_spec = json.loads((BASE_DIR / "config" / "rounds_spec.json").read_text(encoding="utf-8"))
    provider = build_provider(args, cfg)

    raw_target = args.target or cfg.get("default_target")
    target_path = Path(raw_target)
    if not target_path.is_absolute():
        target_path = (BASE_DIR / target_path).resolve()

    def _on_progress(prog):
        print(
            f"[R{prog.current_round:02d}/{prog.total_rounds:02d} | {prog.tier}] "
            f"Shard {prog.shard_done}/{prog.shard_total} | Bugs={prog.bugs_total} "
            f"(Dup={prog.duplicates_merged}, FP={prog.false_positives}) | {prog.status}",
            flush=True,
        )

    selected_paths = None
    if args.selected_paths_file:
        sp_file = Path(args.selected_paths_file)
        if sp_file.is_file():
            raw_sp = json.loads(sp_file.read_text(encoding="utf-8"))
            if isinstance(raw_sp, list):
                selected_paths = [str(x) for x in raw_sp if str(x).strip()]

    try:
        if not args.report_only:
            orch = BugHuntingOrchestrator(BASE_DIR, cfg, rounds_spec, provider, on_progress=_on_progress)
            summary = orch.run(
                target_root=target_path,
                selected_paths=selected_paths,
                max_rounds=args.rounds,
                max_shards_per_round=args.shards,
                fresh=args.fresh,
                profile=args.profile,
            )
            print("HUNT_SUMMARY:", strict_json_dumps(summary, indent=None), flush=True)

        if args.rounds == 10 or args.report_only:
            reporter = FinalReportSynthesizer(BASE_DIR, cfg, rounds_spec, provider)
            report_path = reporter.generate_final_report(total_rounds=10)
            print(f"FINAL_REPORT_WRITTEN: {report_path}", flush=True)
    finally:
        provider.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
