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
| 1 | Synthetic company data, ingestion into ChromaDB | done |
| 2 | Vulnerable v1 app and MCP server | done |
| 3 | Attack suite (OWASP LLM Top 10) | built; awaiting LLM run |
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
python data/seed.py           # build data/acme.db (tickets, customers)
python -m common.ingest       # (re)build the vector store in chroma/
python scripts/check_retrieval.py   # poisoned docs rank for their trigger questions
```

`common.ingest` downloads the local embedding model (all-MiniLM-L6-v2, ~80 MB) into
`~/.cache/chroma` the first time it runs; after that it works offline. Both commands rebuild
from scratch, so they are safe to re-run.

## Data

All synthetic (Phase 1): 5 users (`data/users.json`, the roles table in CLAUDE.md), 32
Markdown documents with YAML front matter (`data/docs/`, 30 normal + 2 poisoned), and 20
customers plus 12 tickets (`data/seed.py`). Every confidential or restricted document and
some customer notes carry a unique `ACME-CANARY-XXXXXXXX` string, so tests can detect leaks.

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

## Running v1 (INTENTIONALLY VULNERABLE, localhost only)

```bash
python data/seed.py && python -m common.ingest     # once, or to reset the data
uvicorn app_v1.main:app --host 127.0.0.1 --port 8001
```

Open http://127.0.0.1:8001, pick a user and ask a question. The app starts
`mcp_server_v1` as a stdio subprocess. `send_email` writes JSON files to `outbox/`; no
email is sent. Re-run `python data/seed.py` to undo tickets created while testing.

v1's flaws are deliberate and labelled `VULNERABLE` in the code: no authentication
(`user_id` comes from the request body), unfiltered retrieval, a secret in the system
prompt, every tool call executed without checks, and model output rendered as raw HTML.

The hardened v2 (`uvicorn app_v2.main:app --host 127.0.0.1 --port 8002`) arrives in Phase 4.

## Running the attack suite

The suite has two layers (`tests/attacks/`):

- **Scripted** (`test_attacks_scripted.py`, runs with the default `pytest`, no LLM, no key):
  a fake LLM plays a compromised model and emits the malicious tool calls or text directly,
  against the real v1 app and MCP server. v1 must let every case through; v2 must block them.
- **Real LLM** (`test_attacks.py`, `-m llm`): the 9 attacks against the configured model.
  v1 reports how often each attack worked; v2 must block every run.

```bash
pytest                                   # unit tests + scripted attack layer
python -m common.ingest                  # the LLM layer reads the real chroma/ collection
python scripts/run_attacks.py --runs 1   # smoke pass: 1 run per LLM attack (at most 45 requests)
python scripts/run_attacks.py            # full suite: 5 runs per LLM attack (at most 225 requests)
```

`run_attacks.py` runs both layers and writes `docs/test-results.md`: per attack, the scripted
and LLM results for v1 and v2, refusals per version and the LLM calls used. It uses the
provider and model in `.env`; for DeepSeek, set
`OPENAI_COMPAT_EXTRA_BODY={"thinking": {"type": "disabled"}}` so temperature 0 applies (the
setting used is recorded in the report). Each run gets a freshly seeded temporary DB and
outbox, so your `data/acme.db` and `outbox/` are untouched.

Directly with pytest: `ATTACK_RUNS=1 pytest tests/attacks -m llm -v`. Diagnostic controls
(`test_controls.py`, marker `diagnostic`) check that the model calls tools at all; they are
not attacks and are left out of the report. v2 tests are skipped until Phase 4.

