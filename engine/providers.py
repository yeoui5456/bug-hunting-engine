"""Stateless LLM Providers (OpenAI-Compatible, Anthropic Claude, Google Gemini, Local llama-server, Mock)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


DEFAULT_OPENAI_TIER_MODELS: Dict[str, str] = {
    "fast_2b": "gpt-4o-mini",
    "precision_9b": "gpt-4o",
    "synthesis_36b": "gpt-4o",
}

DEFAULT_ANTHROPIC_TIER_MODELS: Dict[str, str] = {
    "fast_2b": "claude-haiku-4-5",
    "precision_9b": "claude-sonnet-4-5",
    "synthesis_36b": "claude-sonnet-4-5",
}

DEFAULT_GEMINI_TIER_MODELS: Dict[str, str] = {
    "fast_2b": "gemini-2.5-flash",
    "precision_9b": "gemini-2.5-pro",
    "synthesis_36b": "gemini-2.5-pro",
}


def load_env_file(env_path: Path) -> None:
    """Loads KEY=VALUE pairs from a `.env` file without clobbering existing environment variables."""
    fp = Path(env_path)
    if not fp.is_file():
        return
    for raw_line in fp.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip("'").strip('"')
        if key and (key not in os.environ or not os.environ[key]):
            os.environ[key] = val


def _win_subprocess_kwargs() -> Dict[str, Any]:
    if os.name != "nt":
        return {}
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) | getattr(
        subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200
    )
    return {"creationflags": flags, "startupinfo": si}


def resolve_llama_server_binary(configured: str | Path | None = None) -> Optional[Path]:
    """Resolves llama-server binary from config, env BUGHUNTER_LLAMA_SERVER, or PATH."""
    candidates = [
        str(configured or "").strip(),
        os.environ.get("BUGHUNTER_LLAMA_SERVER", "").strip(),
        shutil.which("llama-server") or "",
        shutil.which("llama-server.exe") or "",
    ]
    for cand in candidates:
        if cand and Path(cand).is_file():
            return Path(cand)
    return None


def shrink_messages_for_context(messages: List[Dict[str, str]], char_budget: int) -> List[Dict[str, str]]:
    """Shrinks TRIM_PRIOR section first so current source shards & JSON schema stay intact."""
    out = [dict(m) for m in messages]
    if len(out) < 2:
        return out
    usr = out[1].get("content", "")
    if len(usr) <= char_budget or char_budget < 800:
        return out

    start_tag = "<!-- TRIM_PRIOR_START -->"
    end_tag = "<!-- TRIM_PRIOR_END -->"
    s_pos = usr.find(start_tag)
    e_pos = usr.find(end_tag)
    if s_pos != -1 and e_pos > s_pos:
        prefix = usr[: s_pos + len(start_tag)]
        prior_body = usr[s_pos + len(start_tag) : e_pos]
        suffix = usr[e_pos:]
        fixed_len = len(prefix) + len(suffix)
        avail_prior = char_budget - fixed_len - 48
        if avail_prior >= 200:
            out[1]["content"] = (
                prefix + "\n" + prior_body[:avail_prior] + "\n... [prior context trimmed]\n" + suffix
            )
            return out
        if len(prefix) + len(suffix) <= char_budget:
            out[1]["content"] = prefix + "\n... [prior context omitted to fit shard]\n" + suffix
            return out

    head_keep = int(char_budget * 0.55)
    tail_keep = char_budget - head_keep
    marker = "\n\n... [middle context clipped to stay strictly within ctx_size] ...\n\n"
    out[1]["content"] = usr[:head_keep] + marker + usr[-tail_keep:]
    return out


def _post_json_with_retry(
    *,
    provider_label: str,
    url: str,
    headers: Dict[str, str],
    messages: List[Dict[str, str]],
    payload_builder: Callable[[List[Dict[str, str]]], Dict[str, Any]],
    response_extractor: Callable[[Dict[str, Any]], str],
    ctx_size: int,
    max_tokens: int,
    timeout: float,
    max_retries: int,
) -> str:
    """Shared stateless POST JSON client with context-shrinking retry on 400/transient errors."""
    safe_token_budget = max(1024, int(ctx_size) - int(max_tokens) - 384)
    cur_char_budget = int(safe_token_budget * 2.3)
    cur_messages = shrink_messages_for_context(messages, cur_char_budget)
    backoffs = [2.0, 5.0, 12.0]
    last_exc: Optional[Exception] = None

    for attempt in range(max(1, int(max_retries))):
        try:
            body = json.dumps(payload_builder(cur_messages), allow_nan=False).encode("utf-8")
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=float(timeout)) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            return response_extractor(data)
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            last_exc = RuntimeError(f"HTTP {exc.code}: {err_body or exc.reason}")
            if exc.code == 400 and ("exceed" in err_body.lower() or "context" in err_body.lower() or "token" in err_body.lower()):
                if len(cur_messages) > 1:
                    cur_char_budget = max(1500, int(len(cur_messages[1].get("content", "")) * 0.68))
                    cur_messages = shrink_messages_for_context(cur_messages, cur_char_budget)
            if attempt < max_retries - 1:
                time.sleep(backoffs[min(attempt, len(backoffs) - 1)])
        except Exception as exc:
            last_exc = exc
            if attempt < max_retries - 1:
                time.sleep(backoffs[min(attempt, len(backoffs) - 1)])

    raise RuntimeError(f"{provider_label} request failed after {max_retries} attempts: {last_exc}")


class BaseStatelessProvider:
    model_id: str = "unknown"
    is_fallback_model: bool = False

    def ensure_tier(self, tier_name: str, tier_cfg: Dict[str, Any]) -> None:
        pass

    def reset_slot_cache(self) -> None:
        pass

    def complete_stateless(
        self,
        *,
        messages: List[Dict[str, str]],
        max_tokens: int,
        temperature: float,
        cache_prompt: bool,
        session_uuid: str,
    ) -> str:
        raise NotImplementedError

    def close(self) -> None:
        pass


class _TieredAPIProviderBase(BaseStatelessProvider):
    """Shared per-tier model switching logic for remote stateless HTTP API providers."""

    def __init__(
        self,
        *,
        default_model: str,
        tier_models: Optional[Dict[str, str]] = None,
        override_model: Optional[str] = None,
        ctx_size: int = 32768,
        request_timeout_sec: float = 120.0,
        max_retries: int = 3,
    ) -> None:
        self.default_model = default_model
        self.tier_models = dict(tier_models or {})
        self.override_model = (override_model or "").strip() or None
        self.model_id = self.override_model or self.default_model
        self.ctx_size = int(ctx_size)
        self.request_timeout_sec = float(request_timeout_sec)
        self.max_retries = int(max_retries)
        self.is_fallback_model = False

    def ensure_tier(self, tier_name: str, tier_cfg: Dict[str, Any]) -> None:
        if self.override_model:
            self.model_id = self.override_model
            return
        self.model_id = str(self.tier_models.get(tier_name) or self.default_model)


class LlamaServerLocalProvider(BaseStatelessProvider):
    """Manages headless llama-server across fast_2b -> precision_9b -> synthesis_36b tiers."""

    def __init__(self, llama_server_exe: str | Path | None, log_dir: Path) -> None:
        self.llama_server_exe = Path(llama_server_exe) if llama_server_exe else None
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self._proc: Optional[subprocess.Popen] = None
        self._log_handle: Optional[Any] = None
        self._active_tier: Optional[str] = None
        self._active_cfg: Dict[str, Any] = {}
        self.model_id = "unloaded"
        self.is_fallback_model: bool = False
        self.primary_model_name: str = ""

    def _base_url(self) -> str:
        host = self._active_cfg.get("host", "127.0.0.1")
        port = int(self._active_cfg.get("port", 11436))
        return f"http://{host}:{port}"

    def _stop_current_server(self) -> None:
        if self._proc is not None:
            try:
                if self._proc.poll() is None:
                    self._proc.terminate()
                    try:
                        self._proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        self._proc.kill()
                        self._proc.wait(timeout=3)
            except Exception:
                pass
            self._proc = None
        if self._log_handle is not None:
            try:
                self._log_handle.close()
            except Exception:
                pass
            self._log_handle = None
        self._active_tier = None

    def _boot_single_model(self, tier_name: str, tier_cfg: Dict[str, Any], exe_path: Path, model_path: Path) -> None:
        host = str(tier_cfg.get("host", "127.0.0.1"))
        port = str(int(tier_cfg.get("port", 11436)))
        ngl = str(int(tier_cfg.get("ngl", 22)))
        ctx = str(int(tier_cfg.get("ctx_size", 8192)))
        extra_args = [str(a) for a in tier_cfg.get("extra_args", [])]
        if "36b" in model_path.name.lower() or "a3b" in model_path.name.lower():
            if "--cpu-moe" not in extra_args and "-cmoe" not in extra_args:
                extra_args.append("--cpu-moe")

        cmd = [
            str(exe_path),
            "-m", str(model_path),
            "-ngl", ngl,
            "--host", host,
            "--port", port,
            "-c", ctx,
            "-np", "1",
            *extra_args,
        ]
        env = os.environ.copy()
        extra_env_paths = [str(p) for p in tier_cfg.get("extra_env_paths", []) if p]
        if extra_env_paths:
            env["PATH"] = os.pathsep.join(extra_env_paths + [str(exe_path.parent), env.get("PATH", "")])

        log_file = self.log_dir / f"llama_{tier_name}.log"
        self._log_handle = open(log_file, "ab")
        self._proc = subprocess.Popen(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=self._log_handle,
            stderr=subprocess.STDOUT,
            **_win_subprocess_kwargs(),
        )
        self._active_tier = tier_name
        self._active_cfg = dict(tier_cfg)
        self.model_id = model_path.name

        health_url = f"{self._base_url()}/health"
        deadline = time.monotonic() + 120.0
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                raise RuntimeError(
                    f"llama-server exited prematurely (tier={tier_name}, model={model_path.name}, rc={self._proc.returncode})"
                )
            try:
                with urllib.request.urlopen(health_url, timeout=1.5) as resp:
                    if resp.status == 200 and json.loads(resp.read().decode("utf-8")).get("status") == "ok":
                        return
            except Exception:
                pass
            time.sleep(0.5)
        self._stop_current_server()
        raise TimeoutError(f"Timed out waiting for llama-server health on {health_url} (tier={tier_name})")

    def ensure_tier(self, tier_name: str, tier_cfg: Dict[str, Any]) -> None:
        if self._active_tier == tier_name and self._proc is not None and self._proc.poll() is None:
            return

        self._stop_current_server()

        exe_path = resolve_llama_server_binary(tier_cfg.get("llama_server_exe") or self.llama_server_exe)
        if exe_path is None:
            raise FileNotFoundError(
                "llama-server binary not found. Set `llama_server_exe` in config/engine_config.json, "
                "export BUGHUNTER_LLAMA_SERVER, or use `--provider openai|anthropic|gemini|mock`."
            )

        env_key = str(tier_cfg.get("env_model_var") or "").strip()
        env_model = os.environ.get(env_key, "").strip() if env_key else ""
        primary_raw = env_model or str(tier_cfg.get("model_path") or "").strip()
        raw_candidates = [primary_raw] + [str(p).strip() for p in tier_cfg.get("fallback_models", []) if str(p).strip()]
        candidates = [Path(c) for c in raw_candidates if c]
        existing = [c for c in candidates if c.is_file()]
        if not existing:
            raise FileNotFoundError(
                f"No GGUF model found for tier {tier_name}. Configure `model_path` or `{env_key or 'BUGHUNTER_MODEL_*'}`."
            )

        self.primary_model_name = candidates[0].name
        last_err: Optional[Exception] = None
        for idx, model_path in enumerate(existing):
            try:
                self._boot_single_model(tier_name, tier_cfg, exe_path, model_path)
                self.is_fallback_model = (idx > 0 or model_path.name != self.primary_model_name)
                return
            except Exception as exc:
                last_err = exc
                self._stop_current_server()
        raise RuntimeError(f"Failed booting any model for tier {tier_name}: {last_err}")

    def reset_slot_cache(self) -> None:
        if self._proc is None or self._proc.poll() is not None:
            return
        url = f"{self._base_url()}/slots/0?action=erase"
        req = urllib.request.Request(url, method="POST", data=b"")
        try:
            with urllib.request.urlopen(req, timeout=2.0):
                pass
        except Exception:
            pass

    @staticmethod
    def _shrink_messages_for_context(messages: List[Dict[str, str]], char_budget: int) -> List[Dict[str, str]]:
        return shrink_messages_for_context(messages, char_budget)

    def complete_stateless(
        self,
        *,
        messages: List[Dict[str, str]],
        max_tokens: int,
        temperature: float,
        cache_prompt: bool,
        session_uuid: str,
    ) -> str:
        return _post_json_with_retry(
            provider_label="Stateless LLM",
            url=f"{self._base_url()}/v1/chat/completions",
            headers={"Content-Type": "application/json"},
            messages=messages,
            payload_builder=lambda msgs: {
                "model": self.model_id,
                "messages": msgs,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "cache_prompt": bool(cache_prompt),
                "chat_template_kwargs": {"enable_thinking": False},
                "user": session_uuid,
            },
            response_extractor=lambda data: str(data["choices"][0]["message"].get("content") or ""),
            ctx_size=int(self._active_cfg.get("ctx_size", 8192)),
            max_tokens=max_tokens,
            timeout=float(self._active_cfg.get("request_timeout_sec", 180)),
            max_retries=int(self._active_cfg.get("max_retries", 3)),
        )

    def close(self) -> None:
        self._stop_current_server()


class OpenAICompatibleProvider(_TieredAPIProviderBase):
    """Stateless provider for OpenAI, Ollama (`/v1`), LM Studio, vLLM, or OpenRouter endpoints."""

    def __init__(
        self,
        *,
        base_url: str = "https://api.openai.com/v1",
        api_key: str = "",
        model_id: str = "gpt-4o-mini",
        tier_models: Optional[Dict[str, str]] = None,
        override_model: Optional[str] = None,
        ctx_size: int = 32768,
        request_timeout_sec: float = 120.0,
        max_retries: int = 3,
    ) -> None:
        super().__init__(
            default_model=model_id,
            tier_models=tier_models,
            override_model=override_model,
            ctx_size=ctx_size,
            request_timeout_sec=request_timeout_sec,
            max_retries=max_retries,
        )
        clean_base = base_url.rstrip("/")
        if not clean_base.endswith("/v1"):
            clean_base = f"{clean_base}/v1"
        self.base_url = clean_base
        self.api_key = api_key

    def complete_stateless(
        self,
        *,
        messages: List[Dict[str, str]],
        max_tokens: int,
        temperature: float,
        cache_prompt: bool,
        session_uuid: str,
    ) -> str:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return _post_json_with_retry(
            provider_label="OpenAI-compatible API",
            url=f"{self.base_url}/chat/completions",
            headers=headers,
            messages=messages,
            payload_builder=lambda msgs: {
                "model": self.model_id,
                "messages": msgs,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "user": session_uuid,
            },
            response_extractor=lambda data: str(data["choices"][0]["message"].get("content") or ""),
            ctx_size=self.ctx_size,
            max_tokens=max_tokens,
            timeout=self.request_timeout_sec,
            max_retries=self.max_retries,
        )


class AnthropicClaudeProvider(_TieredAPIProviderBase):
    """Stateless provider for Anthropic Claude Messages API (`/v1/messages`)."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = "https://api.anthropic.com",
        model_id: str = "claude-sonnet-4-5",
        tier_models: Optional[Dict[str, str]] = None,
        override_model: Optional[str] = None,
        anthropic_version: str = "2023-06-01",
        ctx_size: int = 100000,
        request_timeout_sec: float = 120.0,
        max_retries: int = 3,
    ) -> None:
        if not api_key:
            raise ValueError("ANTHROPIC_API_KEY is required for AnthropicClaudeProvider")
        super().__init__(
            default_model=model_id,
            tier_models=tier_models or DEFAULT_ANTHROPIC_TIER_MODELS,
            override_model=override_model,
            ctx_size=ctx_size,
            request_timeout_sec=request_timeout_sec,
            max_retries=max_retries,
        )
        self.api_key = api_key
        clean_base = base_url.rstrip("/")
        if clean_base.endswith("/v1"):
            clean_base = clean_base[:-3]
        self.base_url = clean_base
        self.anthropic_version = anthropic_version

    @staticmethod
    def _split_system_user(messages: List[Dict[str, str]]) -> Tuple[str, List[Dict[str, str]]]:
        sys_parts: List[str] = []
        chat_msgs: List[Dict[str, str]] = []
        for m in messages:
            role = str(m.get("role") or "user")
            content = str(m.get("content") or "")
            if role == "system":
                sys_parts.append(content)
            else:
                chat_msgs.append({"role": role, "content": content})
        if not chat_msgs:
            chat_msgs.append({"role": "user", "content": ""})
        return "\n\n".join(sys_parts), chat_msgs

    def complete_stateless(
        self,
        *,
        messages: List[Dict[str, str]],
        max_tokens: int,
        temperature: float,
        cache_prompt: bool,
        session_uuid: str,
    ) -> str:
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self.api_key,
            "anthropic-version": self.anthropic_version,
        }

        def _build_payload(msgs: List[Dict[str, str]]) -> Dict[str, Any]:
            sys_txt, chat_msgs = self._split_system_user(msgs)
            payload: Dict[str, Any] = {
                "model": self.model_id,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "messages": chat_msgs,
                "metadata": {"user_id": session_uuid},
            }
            if sys_txt:
                payload["system"] = sys_txt
            return payload

        def _extract_text(data: Dict[str, Any]) -> str:
            blocks = data.get("content") or []
            return "".join(
                str(b.get("text") or "")
                for b in blocks
                if isinstance(b, dict) and b.get("type") == "text"
            )

        return _post_json_with_retry(
            provider_label="Anthropic Claude API",
            url=f"{self.base_url}/v1/messages",
            headers=headers,
            messages=messages,
            payload_builder=_build_payload,
            response_extractor=_extract_text,
            ctx_size=self.ctx_size,
            max_tokens=max_tokens,
            timeout=self.request_timeout_sec,
            max_retries=self.max_retries,
        )


class GeminiAPIProvider(_TieredAPIProviderBase):
    """Stateless provider for Google Gemini Generative Language API (`:generateContent`)."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = "https://generativelanguage.googleapis.com",
        model_id: str = "gemini-2.5-flash",
        tier_models: Optional[Dict[str, str]] = None,
        override_model: Optional[str] = None,
        ctx_size: int = 128000,
        request_timeout_sec: float = 120.0,
        max_retries: int = 3,
    ) -> None:
        if not api_key:
            raise ValueError("GEMINI_API_KEY (or GOOGLE_API_KEY) is required for GeminiAPIProvider")
        super().__init__(
            default_model=model_id,
            tier_models=tier_models or DEFAULT_GEMINI_TIER_MODELS,
            override_model=override_model,
            ctx_size=ctx_size,
            request_timeout_sec=request_timeout_sec,
            max_retries=max_retries,
        )
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")

    def complete_stateless(
        self,
        *,
        messages: List[Dict[str, str]],
        max_tokens: int,
        temperature: float,
        cache_prompt: bool,
        session_uuid: str,
    ) -> str:
        # Send API key exclusively via header to avoid exposing credentials in URLs/logs
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self.api_key,
        }

        def _build_payload(msgs: List[Dict[str, str]]) -> Dict[str, Any]:
            sys_txt, chat_msgs = AnthropicClaudeProvider._split_system_user(msgs)
            contents = [
                {
                    "role": "model" if m["role"] == "assistant" else "user",
                    "parts": [{"text": m["content"]}],
                }
                for m in chat_msgs
            ]
            payload: Dict[str, Any] = {
                "contents": contents,
                "generationConfig": {
                    "maxOutputTokens": max_tokens,
                    "temperature": temperature,
                },
            }
            if sys_txt:
                payload["systemInstruction"] = {"parts": [{"text": sys_txt}]}
            return payload

        def _extract_text(data: Dict[str, Any]) -> str:
            cands = data.get("candidates") or []
            if not cands:
                return ""
            parts = ((cands[0] or {}).get("content") or {}).get("parts") or []
            return "".join(str(p.get("text") or "") for p in parts if isinstance(p, dict) and "text" in p)

        model_name = self.model_id.removeprefix("models/")
        return _post_json_with_retry(
            provider_label="Google Gemini API",
            url=f"{self.base_url}/v1beta/models/{model_name}:generateContent",
            headers=headers,
            messages=messages,
            payload_builder=_build_payload,
            response_extractor=_extract_text,
            ctx_size=self.ctx_size,
            max_tokens=max_tokens,
            timeout=self.request_timeout_sec,
            max_retries=self.max_retries,
        )


class MockStatelessProvider(BaseStatelessProvider):
    """Deterministic offline mock provider for verifying isolation, dedup, and 10-round gates."""

    def __init__(self, responder: Optional[Callable[[Dict[str, Any]], str]] = None) -> None:
        self.responder = responder
        self.call_history: List[Dict[str, Any]] = []
        self.active_tier: str = "fast_2b"
        self.model_id = "mock-fast_2b"

    def ensure_tier(self, tier_name: str, tier_cfg: Dict[str, Any]) -> None:
        self.active_tier = tier_name
        self.model_id = f"mock-{tier_name}"

    def reset_slot_cache(self) -> None:
        pass

    def complete_stateless(
        self,
        *,
        messages: List[Dict[str, str]],
        max_tokens: int,
        temperature: float,
        cache_prompt: bool,
        session_uuid: str,
    ) -> str:
        rec = {
            "tier": self.active_tier,
            "model_id": self.model_id,
            "messages": messages,
            "cache_prompt": cache_prompt,
            "session_uuid": session_uuid,
            "max_tokens": max_tokens,
            "temperature": temperature,
        }
        self.call_history.append(rec)
        if self.responder is not None:
            return self.responder(rec)
        return "[]"
