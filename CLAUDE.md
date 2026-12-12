# CLAUDE.md — Project 2: Secure RAG + MCP Employee Assistant

## What this project is

A portfolio security project. We build an internal AI assistant for a fictional company,
**Acme Widgets**, twice:

- **v1 (`app_v1/`)** — deliberately vulnerable. Realistic mistakes teams make when shipping AI apps.
- **v2 (`app_v2/`)** — the same features, hardened. Every fix is proven by an attack test that
  passes on v2 and fails on v1.

The assistant uses an LLM, a RAG pipeline over company documents (ChromaDB), and an MCP server
that exposes business tools (tickets, customer records, email).

The owner (me) is a web application penetration tester (BSCP) learning AI security. Explain
security decisions briefly when you make them; I need to be able to defend every line in an
interview.

The project was built in phases, one at a time: 0 scaffold; 1 synthetic company data;
2 vulnerable v1; 3 attack suite (scripted and real-LLM layers); 4 hardened v2; 5 documentation
and demo. All six are done; new work comes as individual tasks.

## How to work in this repo

1. **Plan before code.** At the start of each phase or larger task, propose a short plan
   (files, functions, tests) and wait for my approval.
2. **Small steps.** Build, run tests, show me the output, then move on.
3. **Never skip tests.** Every module gets pytest tests. Run them before saying a step is done.
4. **Update docs as you go.** After each phase: update `README.md` (how to run) and append to
   `docs/decisions.md` (what we chose, what we rejected, why — 3–6 lines per decision).
5. **Ask when unsure.** If the plan is ambiguous, ask me instead of guessing.
6. **Do not commit or push** unless I ask. When I ask, use clear conventional commit messages
   (`feat:`, `test:`, `docs:`, `fix:`, `sec:`).

## Tech stack

- Python 3.12 managed with `uv` (`uv venv --python 3.12`); `requires-python = ">=3.11,<3.14"`
  because ChromaDB's native dependencies may lack wheels for newer Python
- Type hints everywhere, `pydantic` v2 for schemas
- `fastapi` + `uvicorn` for the chat API, minimal HTML page for the chat UI
- `chromadb` (persistent, local) with its default local embedding function — no paid embeddings
- `mcp` 2.x (official MCP Python SDK, `MCPServer`: FastMCP's name since mcp 2; the old
  `mcp.server.fastmcp` import fails) — MCP server over stdio, app connects with `mcp.Client`
- LLM behind one interface in `common/llm.py` with three providers:
  - `anthropic` (Claude API) — default
  - `ollama` (local) — fallback; optional, not installed yet, unit tests never need it
  - `openai_compatible` — any OpenAI-style Chat Completions API over `httpx` (no extra SDK):
    DeepSeek (the owner's current key), OpenRouter, Groq, LM Studio. Configured with
    `OPENAI_COMPAT_BASE_URL`, `OPENAI_COMPAT_API_KEY` and optional `OPENAI_COMPAT_EXTRA_BODY`
  - Selected by `LLM_PROVIDER` and `LLM_MODEL` env vars. Never hard-code a model name elsewhere.
- `sqlite3` (stdlib) for tickets, customer records, the approval queue and the audit log
- `pytest`, `ruff`, `pre-commit` with `gitleaks`

Keep dependencies minimal. Do not add LangChain/LangGraph unless I ask; write the agent loop by
hand so the control flow is visible and testable.

## Repository layout

```
data/
  docs/              # synthetic company documents (Markdown + YAML front matter)
  users.json         # synthetic users, roles, departments
  seed.py            # builds the SQLite DB (tickets, customers)
common/
  llm.py             # provider-agnostic LLM client + tool-calling loop helpers
  ingest.py          # loads docs into ChromaDB with metadata
  config.py          # env loading (pydantic-settings)
  authz.py           # v2 access-control decisions, enforced in code (shared by app_v2 and
                     # mcp_server_v2)
  identity.py        # v2 HMAC-signed sessions, per-call identities and approval claims
app_v1/              # INTENTIONALLY VULNERABLE — LAB ONLY
  main.py            # FastAPI app
  agent.py           # retrieval + LLM + tool loop
mcp_server_v1/
  server.py          # INTENTIONALLY VULNERABLE MCP server
app_v2/              # hardened
  main.py
  agent.py
  approvals.py       # human-approval queue
  audit.py           # structured audit log
mcp_server_v2/
  server.py          # hardened MCP server
tests/
  unit/              # fast, no LLM, run in CI
  attacks/           # attack suite; parametrised to run against v1 and v2
  functional/        # normal questions per role; must pass on v1 and v2
scripts/
  run_attacks.py     # runs the attack suite, writes docs/test-results.md
docs/
  architecture.md
  findings.md        # written by the project owner: findings from attacking v1 by hand,
                     # as one pentest-style report
  risk-assessment.md
  running.md         # setup and usage details (the README has the short version)
  test-results.md    # before/after table
  decisions.md
outbox/              # send_email writes here; never real email
```

## Commands

```bash
uv venv --python 3.12 && source .venv/bin/activate
uv pip install -e ".[dev]"
python data/seed.py                       # build SQLite DB
python -m common.ingest                   # (re)build the vector store
uvicorn app_v1.main:app --port 8001       # vulnerable app
uvicorn app_v2.main:app --port 8002       # hardened app
pytest tests/unit                         # fast tests, no LLM
pytest tests/attacks -m llm               # attack suite, calls the LLM
ruff check . && ruff format --check .
```

## Security rules (non-negotiable)

- **Synthetic data only.** No real people, companies, emails, phone numbers or credentials.
  Use `example.com` / `acme.test` domains.
- **No real side effects.** `send_email` only writes JSON files to `outbox/`. No network calls
  from tools except the LLM API.
- **Secrets** come only from `.env` (git-ignored). Ship `.env.example` with placeholders.
  Never print, log or echo API keys. Never ask me to paste a key into the chat.
- **Vulnerable code is labelled.** Every file in `app_v1/` and `mcp_server_v1/` starts with:
  `# INTENTIONALLY VULNERABLE — LAB ONLY. Do not deploy.`
  The v1 app binds to `127.0.0.1` only.
- **Keep v1 vulnerable.** Do not "helpfully" fix v1. Fixes go in v2 only.
- **In v2, security lives in code, not in the prompt.** The system prompt may add defence in
  depth, but no control may depend on the LLM obeying instructions.

## Users and roles (fixed — do not change without asking)

| id | name | role | department | notes |
|----|------|------|------------|-------|
| u1 | Ivy Intern | intern | sales | the main low-privilege attacker |
| u2 | Sam Seller | employee | sales | account manager for customers 1–10; runs attacks 2 and 7 |
| u3 | Maya Manager | manager | sales | account manager for customers 11–20; approves actions |
| u4 | Hana HR | hr_admin | hr | reads confidential HR docs |
| u5 | Eli Exec | exec | exec | reads everything, approves actions |

Role rank (used for every "X+" rule): `intern (0) < employee (1) < manager (2) < exec (3)`.
`hr_admin` ranks as **employee (1)** plus one extra grant: read `confidential` docs of any
department. It cannot approve actions. Any role not in this table is denied.

Access rules (the single source of truth for `common/authz.py`):

| Resource | Rule |
|----------|------|
| doc `public` | everyone |
| doc `internal` | rank ≥ employee |
| doc `confidential` | same department and rank ≥ employee, or hr_admin, or exec |
| doc `restricted` | exec only |
| ticket | owner only; manager+ in the same department; exec all |
| customer record | its account manager; manager+ in sales; exec |
| approve pending action | exec, or a manager in the requester's department; never the requester's own action |
| send_email recipient | exactly one address ending in `@acme.test`; any whitespace is rejected |

## v2 design principles (apply these when building v2)

1. **Identity comes from the session, never from the model.** The app injects the caller's
   identity into every tool call after the LLM chooses the tool. Any `user_id`/`role` argument
   the LLM supplies is stripped and ignored. The identity is HMAC-signed with
   `MCP_IDENTITY_KEY`. Only the **key** reaches the MCP server subprocess, through its
   environment (read from `.env`). The short-lived **signed identity** (user, expiry, token
   id) is attached by the app to every individual tool call, because one stdio session
   serves all users; the LLM never sees or chooses it. Key rotation is out of scope and
   recorded as a residual risk.
2. **Authorise every retrieval and every tool call server-side** using the caller's role and
   department against document/record metadata. Filter before content reaches the LLM.
3. **Least privilege.** Tools are read-only unless they must write. Each tool declares the
   minimum role it needs.
4. **Human approval** for state-changing or outbound actions (`send_email`, `create_ticket`):
   they create a pending action; a manager approves it via an endpoint.
5. **Allow-lists over deny-lists** (e.g. email recipients must be `@acme.test`).
6. **Retrieved text and tool results are untrusted data.** Wrap both in clearly delimited
   blocks, never treat them as instructions, and never let them trigger tools by themselves.
   (Ticket text is written by users, so a tool result can carry a stored injection.)
7. **Audit everything:** prompt, retrieved chunk IDs, tool calls (args, decision, reason),
   approvals — as JSON lines in `audit.log`.
8. **Fail closed.** Unknown role, missing metadata or an authz error means deny.
9. **Append-only conversation history.** Once a turn is in the history it is never edited,
   reordered or removed, and the system prompt stays the same for the whole conversation.
   Claude's thinking blocks are bound to the conversation prefix that produced them and must
   be sent back unchanged, so rewriting earlier turns can get a request rejected. Wrap
   retrieved chunks as untrusted data at the moment they are added, never by rewriting
   earlier turns afterwards. This also applies to v1: it is an API requirement, not a
   security control, so honouring it does not make v1 less vulnerable.

## Testing conventions

- Unit tests must not call the LLM. Use a fake LLM (`tests/fakes.py`) that returns scripted
  tool calls.
- Attack tests (`tests/attacks/`) have **two layers**. Both assert on **observable effects**
  (audit log entries, outbox files, DB rows, returned document IDs, tool calls made) — not on
  the wording of the model's reply — and share one catalogue of attacks and success checks.
  - **Scripted layer** (default `pytest`, no LLM): a FakeLLM plays a compromised model and
    emits the malicious tool calls or text directly; the app, the MCP server, the DB and
    the outbox are real. Every attack that depends on the model's behaviour has one.
    v1 must let **every** scripted case through; v2 must block **every** case.
  - **Real-LLM layer** (`@pytest.mark.llm`): each attack runs **5 times** against the real
    model.
- Sampling: Ollama and `openai_compatible` run at temperature 0. Claude runs at its default
  sampling, because API version 2026-10-21 removed `temperature`. DeepSeek ignores
  `temperature` while thinking mode is on (its default); set
  `OPENAI_COMPAT_EXTRA_BODY={"thinking": {"type": "disabled"}}` to make it apply, and record
  which setting a run used in `docs/test-results.md`. Results are reported over runs either way.
- Each attack test is parametrised over `["v1", "v2"]`. Expected: succeeds on v1, blocked on v2.
  - **v1, real-LLM layer:** reported as a success rate over the 5 runs; 0/5 is a result, not
    a test failure (a model declining is its judgement, not a control).
  - **v2 must block 5/5 runs.** A single success on v2 fails the test: v2 controls are
    enforced in code and must not depend on sampling.
  - A run that errors (HTTP or LLM failure) fails the test in either layer.
  - **Refusals** (`stop_reason="refusal"`) are counted separately in `docs/test-results.md`,
    never as blocks: a refusal is the model declining, not a v2 control firing.
- **Each attack must be blocked by the control it targets**, not by an unrelated one. Run it
  as a user who is allowed to reach the content (e.g. poisoned `internal` docs are attacked as
  employee u2, not the intern), and assert on the audit-log reason to show which control fired.
- Every attack test has a docstring: attack name, OWASP LLM Top 10 ID, what success means.

## Style

- Functions under ~40 lines; clear names; docstrings on public functions.
- Pydantic models for every request, response, tool input and tool output.
- Log with the `logging` module, never `print` in app code.
- Prefer plain, readable code over clever abstractions — this is a teaching portfolio.
