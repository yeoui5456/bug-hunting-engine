# Autonomous Deep Bug Hunting Engine (`AURA // BUG-HUNTER`)

A **10-round memory-isolated, AST-verified static & LLM bug hunting engine** with a dedicated **Web Console (:7400)**, canonical bug deduplication ledger, adversarial refutation pass, and per-project versioned reporting (`v1`, `v2`, ...).

## Key Features

- **Strict 10-Round Zero-Memory Isolation**: Every shard scan and round synthesis runs as an independent stateless session (`cache_prompt=False`, zero chat history reuse, and session UUID audit logging).
- **Read-Only SHA-256 Snapshot**: Never edits your target repository during analysis; snapshots only matching source files into an isolated workspace.
- **AST Guard & Hallucination Filtering**: Verifies line ranges, symbols, `try/except`, `None` checks, path containment, and guard hints against the actual snapshot code before promoting findings.
- **Adversarial Refutation Pass**: Feeds `POTENTIAL` findings + full enclosing AST functions into independent verification passes to flip false positives (`FALSE POSITIVE`) instead of padding noise.
- **Per-Project Report Isolation**: Stores versioned reports (`reports/<project_slug>/final_report_v1.md`, `v2`, ...) and version diffs strictly inside each target project's directory so scanning multiple repositories never mixes versions.
- **Multi-Backend Execution (API + Local LLM)**: Supports **Anthropic Claude API**, **Google Gemini API**, **OpenAI / Ollama / vLLM / LM Studio**, tiered local **`llama.cpp` (`llama-server`)**, and deterministic offline `--mock`.

## Project Structure

```text
.
├── config/
│   ├── engine_config.json          # Portable runtime & tier model config
│   ├── engine_config.example.json  # Template config
│   └── rounds_spec.json            # 10-round perspective specification
├── engine/
│   ├── isolation.py                # Stateless prompt isolation + CoT stripping
│   ├── ledger.py                   # Deduplication & verification-state ledger
│   ├── models.py                   # Pydantic schemas + safe atomic JSON writes
│   ├── orchestrator.py             # 10-round coordinator + checkpoint/resume
│   ├── providers.py                # Claude, Gemini, OpenAI, llama-server, & Mock providers
│   ├── reporter.py                 # Per-project versioned 13-section synthesizer
│   ├── snapshot.py                 # Read-only SHA-256 selective file snapshotter
│   ├── static_probe.py             # AST sliding windows + risk signals + optional oxlint
│   └── verifier.py                 # Source line + AST guard verification gate
├── examples/sample_buggy_repo/     # Deliberately buggy demo repo for smoke tests
├── prompts/templates/              # Jinja2 templates for hunt, refutation, & synthesis
├── static/                         # Web Console SPA assets
├── tests/                          # Pytest isolation, provider, & console tests
├── .env.example                    # API keys & local model path template
├── run_engine.py                   # CLI entrypoint
└── web_console.py                  # Standalone Web Console (:7400)
```

## Quick Start

### 1. Install Dependencies

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

### 2. Offline Smoke Test (No LLM Required)

```bash
python run_engine.py --target examples/sample_buggy_repo --rounds 10 --shards 2 --mock --fresh
```

### 3. Run with Cloud APIs (Claude / Gemini / OpenAI)

**Anthropic Claude** (auto-routes `fast_2b` → `claude-haiku-4-5`, `precision_9b`/`synthesis_36b` → `claude-sonnet-4-5`):
```bash
export ANTHROPIC_API_KEY="sk-ant-..."
python run_engine.py --target /path/to/repo --provider anthropic --fresh
```

**Google Gemini** (auto-routes `fast_2b` → `gemini-2.5-flash`, `precision_9b`/`synthesis_36b` → `gemini-2.5-pro`):
```bash
export GEMINI_API_KEY="AIza..."
python run_engine.py --target /path/to/repo --provider gemini --fresh
```

**OpenAI / Ollama / LM Studio / vLLM** (`/v1` compatible):
```bash
# OpenAI
export OPENAI_API_KEY="sk-..."
python run_engine.py --target /path/to/repo --provider openai --fresh

# Local Ollama
python run_engine.py --target /path/to/repo --provider openai --api-base http://127.0.0.1:11434/v1 --api-model qwen2.5-coder:7b --fresh
```

### 4. Run with Local Tiered `llama-server` (GGUF)

Configure `llama_server_exe` and `tiers.*.model_path` in `config/engine_config.json` (or export `BUGHUNTER_LLAMA_SERVER`, `BUGHUNTER_MODEL_FAST`, `BUGHUNTER_MODEL_PRECISION`, `BUGHUNTER_MODEL_SYNTHESIS`), then run:

```bash
python run_engine.py --target /path/to/repo --provider llama --fresh
```

### 5. Launch the Web Console (`:7400`)

```bash
export BUGHUNTER_WORKSPACE_ROOT=/path/to/your/projects   # optional, defaults to parent directory
python web_console.py
```

Open `http://127.0.0.1:7400` in your browser to choose repositories, pick the LLM backend (`Auto / Claude / Gemini / OpenAI / Local llama-server / Mock`), toggle files, monitor session UUIDs, and browse per-project versioned reports.

## Running Tests

```bash
python -m pytest -v
```

## License

[MIT](LICENSE)
