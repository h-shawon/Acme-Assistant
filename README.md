# Secure RAG + MCP Employee Assistant (Acme Widgets)

An internal AI assistant for a fictional company, built twice: **v1** with the mistakes teams
make when shipping LLM apps (RAG without access control, an MCP server that trusts the model),
and **v2** with the same features hardened, each fix proven by an attack test.

> **⚠ LAB ONLY.** `app_v1/` and `mcp_server_v1/` are **intentionally vulnerable**. They bind to
> `127.0.0.1` only. Do not deploy them or expose them to a network. All data is synthetic
> (`acme.test`, `example.com`).

## Status

| Phase | What | Status |
|-------|------|--------|
| 0 | Scaffold: config, LLM client, fake LLM, tooling | done |
| 1 | Synthetic company data, ingestion into ChromaDB | not started |
| 2 | Vulnerable v1 app and MCP server | not started |
| 3 | Attack suite (OWASP LLM Top 10) | not started |
| 4 | Hardened v2 | not started |
| 5 | Documentation and demo | not started |

See [`docs/BUILD_PLAN.md`](docs/BUILD_PLAN.md) for the plan and
[`docs/decisions.md`](docs/decisions.md) for the design decisions.

## Quick start

Requires [uv](https://docs.astral.sh/uv/). Python 3.12 is installed by uv if missing.

```bash
uv venv --python 3.12 && source .venv/bin/activate
uv pip install -e ".[dev]"
cp .env.example .env          # then edit .env: set LLM_MODEL and your API key
pytest tests/unit             # fast tests, no LLM, no network
```

Configuration lives only in `.env` (git-ignored); see `.env.example` for every setting.
`LLM_MODEL` has no default and must be set. `LLM_PROVIDER` is one of:

| Provider | Needs | Notes |
|----------|-------|-------|
| `anthropic` (default) | `ANTHROPIC_API_KEY` | Claude; no temperature (API 2026-10-21) |
| `ollama` | `OLLAMA_BASE_URL` | local models, temperature 0 |
| `openai_compatible` | `OPENAI_COMPAT_BASE_URL`, `OPENAI_COMPAT_API_KEY` | DeepSeek, OpenRouter, Groq, LM Studio; https required except localhost |

Check your `.env` with one real request (costs one small call):

```bash
python scripts/smoke_llm.py
```

## Development

```bash
ruff check . && ruff format --check .
pre-commit run --all-files    # ruff + gitleaks secret scan
pytest -m llm                 # attack suite (Phase 3+): calls the real LLM, costs money
```

Unit tests never call an LLM: they use `tests/fakes.py::FakeLLM`, and a fixture strips all
LLM/API environment variables and ignores `.env`.

Running the apps (`uvicorn app_v1.main:app --port 8001`, `uvicorn app_v2.main:app --port 8002`)
arrives in Phases 2 and 4.
