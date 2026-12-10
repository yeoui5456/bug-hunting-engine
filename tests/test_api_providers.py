"""Tests for Anthropic Claude, Google Gemini, OpenAI-compatible, and CLI/Console backend selection."""
from __future__ import annotations

import json
import sys
import types
import urllib.request
from pathlib import Path

from starlette.testclient import TestClient

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from engine.providers import (
    AnthropicClaudeProvider,
    GeminiAPIProvider,
    OpenAICompatibleProvider,
)
import run_engine
import web_console


class _FakeHTTPResponse:
    def __init__(self, payload: dict, status: int = 200) -> None:
        self._raw = json.dumps(payload).encode("utf-8")
        self.status = status

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def test_anthropic_claude_provider_stateless_payload_and_tiers(monkeypatch) -> None:
    captured: list[dict] = []

    def fake_urlopen(req: urllib.request.Request, timeout: float = 0):
        captured.append({
            "url": req.full_url,
            "headers": {k.lower(): v for k, v in req.header_items()},
            "body": json.loads(req.data.decode("utf-8")),
        })
        return _FakeHTTPResponse({"content": [{"type": "text", "text": "[]"}]})

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    prov = AnthropicClaudeProvider(api_key="sk-ant-test")
    prov.ensure_tier("fast_2b", {})
    assert prov.model_id == "claude-haiku-4-5"
    prov.ensure_tier("precision_9b", {})
    assert prov.model_id == "claude-sonnet-4-5"

    out = prov.complete_stateless(
        messages=[{"role": "system", "content": "sys prompt"}, {"role": "user", "content": "scan code"}],
        max_tokens=1000,
        temperature=0.1,
        cache_prompt=False,
        session_uuid="r02-s01-abc",
    )
    assert out == "[]"
    assert captured[0]["url"].endswith("/v1/messages")
    assert captured[0]["headers"]["x-api-key"] == "sk-ant-test"
    assert captured[0]["body"]["system"] == "sys prompt"
    assert captured[0]["body"]["messages"] == [{"role": "user", "content": "scan code"}]


def test_gemini_api_provider_uses_header_key_and_tiers(monkeypatch) -> None:
    captured: list[dict] = []

    def fake_urlopen(req: urllib.request.Request, timeout: float = 0):
        captured.append({
            "url": req.full_url,
            "headers": {k.lower(): v for k, v in req.header_items()},
            "body": json.loads(req.data.decode("utf-8")),
        })
        return _FakeHTTPResponse({"candidates": [{"content": {"parts": [{"text": '[{"title":"ok"}]'}]}}]})

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    prov = GeminiAPIProvider(api_key="AIza-secret-test")
    prov.ensure_tier("fast_2b", {})
    assert prov.model_id == "gemini-2.5-flash"
    prov.ensure_tier("synthesis_36b", {})
    assert prov.model_id == "gemini-2.5-pro"

    out = prov.complete_stateless(
        messages=[{"role": "system", "content": "sys"}, {"role": "user", "content": "usr"}],
        max_tokens=800,
        temperature=0.05,
        cache_prompt=False,
        session_uuid="r11-s00-xyz",
    )
    assert out == '[{"title":"ok"}]'
    # Secret API key must live in header, NEVER in URL query string
    assert "AIza-secret-test" not in captured[0]["url"]
    assert captured[0]["headers"]["x-goog-api-key"] == "AIza-secret-test"
    assert captured[0]["url"].endswith("/v1beta/models/gemini-2.5-pro:generateContent")
    assert captured[0]["body"]["systemInstruction"]["parts"][0]["text"] == "sys"


def test_openai_compatible_provider_and_cli_auto_selection(monkeypatch) -> None:
    captured: list[dict] = []

    def fake_urlopen(req: urllib.request.Request, timeout: float = 0):
        captured.append({
            "url": req.full_url,
            "headers": {k.lower(): v for k, v in req.header_items()},
            "body": json.loads(req.data.decode("utf-8")),
        })
        return _FakeHTTPResponse({"choices": [{"message": {"content": "clean"}}]})

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    prov = OpenAICompatibleProvider(base_url="http://127.0.0.1:11434", api_key="k", model_id="qwen2.5-coder:7b")
    assert prov.base_url == "http://127.0.0.1:11434/v1"
    assert prov.complete_stateless(
        messages=[{"role": "system", "content": "s"}, {"role": "user", "content": "u"}],
        max_tokens=500,
        temperature=0.1,
        cache_prompt=False,
        session_uuid="r01-s01-1",
    ) == "clean"
    assert captured[0]["url"] == "http://127.0.0.1:11434/v1/chat/completions"

    cfg = json.loads((ENGINE_ROOT / "config" / "engine_config.json").read_text(encoding="utf-8"))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-auto")

    args = types.SimpleNamespace(mock=False, provider="auto", api_base=None, api_model=None)
    auto_prov = run_engine.build_provider(args, cfg)
    assert isinstance(auto_prov, AnthropicClaudeProvider)


def test_web_console_status_reports_api_readiness_without_leaking_keys(monkeypatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "AIza-do-not-expose")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    client = TestClient(web_console.app)
    resp = client.get("/api/status")
    assert resp.status_code == 200
    body = resp.json()
    ready = body.get("api_providers_ready")
    assert isinstance(ready, dict)
    assert ready["gemini"] is True
    assert ready["anthropic"] is False
    assert "AIza-do-not-expose" not in resp.text
