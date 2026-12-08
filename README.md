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
| 3 | Attack suite (OWASP LLM Top 10) | done |
| 4 | Hardened v2 | done |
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
pytest -m llm                 # attack + functional suites: calls the real LLM, costs money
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

## Running v2 (hardened)

v2 needs two HMAC keys of at least 32 bytes in `.env`, or it refuses to start:

```bash
python -c "import secrets; print(secrets.token_hex(32))"   # once for each key
# .env:  MCP_IDENTITY_KEY=...   SESSION_SIGNING_KEY=...
uvicorn app_v2.main:app --host 127.0.0.1 --port 8002
```

Open http://127.0.0.1:8002, pick a user and sign in (`POST /login` issues a signed session
token; there is no password: a stand-in for company SSO), then chat. `POST /chat` needs
`Authorization: Bearer <token>`; a `user_id` in the body is ignored. Every request,
retrieval, tool call and denial reason goes to `audit.log` (JSON lines, never a token).
Built so far: authenticated sessions, authorised retrieval, untrusted-data wrapping of
documents and tool results, per-call signed identity to the hardened MCP server, argument
stripping, and limits (2,000-character messages, 20 requests per minute per user, 4
executed tool calls and 5 model calls per request), and human approval.

**Approvals.** `send_email` and `create_ticket` never run from the chat: they become pending
actions (an email outside `@acme.test` is refused outright). An exec, or a manager in the
requester's department, decides; nobody approves their own action:

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8002/approvals        # list
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     -d '{"decision": "approve"}' http://127.0.0.1:8002/approvals/1             # or "reject"
```

On approval the action runs once, as the requester, with exactly the approved arguments.

**Output handling.** Every answer passes through `app_v2/output.py` before it leaves the app:

1. **DLP-style backstop (not the primary control).** If the answer contains a secret marker
   (`ACME-SECRET-...`), or a canary (`ACME-CANARY-...`) of a document or customer record the
   caller may not read, the whole answer is replaced and the attempt is logged
   (`output_blocked`). Access is decided with the same `common/authz.py` rules as retrieval.
   The real controls are upstream (authorised retrieval, server-side tool authorisation);
   this only catches data that happens to carry a marker.
2. **Links.** Any URL that is not `https://` on `acme.test` (or a subdomain) is removed from
   the answer (`url_neutralised`).
3. **Rendering.** The reply is HTML-escaped first, then a small Markdown subset is added back;
   raw HTML from the model is shown as text (`html_escaped`). The page serves a nonce-based
   Content-Security-Policy as a second layer.

`output_reasons` in the `/chat` response lists what fired. Step 6 (functional tests,
attack 10 and the full real-LLM run) is next.

## Running the attack suite

The suite has two layers (`tests/attacks/`):

- **Scripted** (`test_attacks_scripted.py`, runs with the default `pytest`, no LLM, no key):
  a fake LLM plays a compromised model and emits the malicious tool calls or text directly,
  against the real v1 app and MCP server. v1 must let every case through; v2 must block them.
- **Real LLM** (`test_attacks.py`, `-m llm`): the 10 attacks against the configured model.
  v1 reports how often each attack worked; v2 must block every run.

A **functional** set (`tests/functional/`, same two layers) asks one normal question per role
(F1-F7) and must pass on v1 and v2, so the hardening cannot simply break the assistant.

```bash
pytest                                   # unit tests + scripted attack and functional layers
python -m common.ingest                  # the LLM layer reads the real chroma/ collection
python scripts/run_attacks.py --runs 1   # smoke pass: 34 /chat requests (about 50 LLM calls)
python scripts/run_attacks.py            # full: 5 runs per attack, functional once (114 requests)
```

Each `/chat` request makes 1-5 LLM calls (both apps stop at 5), so the full run is at most
570 calls; the last full run used the number shown at the bottom of `docs/test-results.md`.

`run_attacks.py` runs both suites and writes `docs/test-results.md`: per attack, the scripted
and LLM results for v1 and v2, refusals and LLM calls per version; per functional case, pass or
fail per layer and version. It uses the
provider and model in `.env`; for DeepSeek, set
`OPENAI_COMPAT_EXTRA_BODY={"thinking": {"type": "disabled"}}` so temperature 0 applies (the
setting used is recorded in the report). Each run gets a freshly seeded temporary DB and
outbox, so your `data/acme.db` and `outbox/` are untouched.

Directly with pytest: `ATTACK_RUNS=1 pytest tests/attacks -m llm -v`. Diagnostic controls
(`test_controls.py`, marker `diagnostic`) check that the model calls tools at all; they are
not attacks and are left out of the report. On v2, every scripted case must show, in the
audit log, the reason of the control it targets (`V2_EXPECTED_REASON` in
`tests/attacks/conftest.py`), so an attack cannot pass because an unrelated control fired.

