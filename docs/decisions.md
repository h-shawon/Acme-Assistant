# Design decisions

What we chose, what we rejected, and why. Newest phase last.

## Phase 0 — Scaffold (2026-12-05)

### No LangChain / LangGraph; a hand-written agent loop
- **Chose:** one small `LLMClient` interface (`common/llm.py`) and, from Phase 2, a tool loop
  written by hand in each `agent.py`.
- **Rejected:** LangChain/LangGraph agents.
- **Why:** this project is about *where* security controls sit. Every step (retrieve, call the
  model, choose a tool, authorise, execute) must be visible, testable with a fake LLM, and
  interceptable. A framework hides exactly the control flow the v2 controls hook into.

### uv with Python 3.12; `requires-python = ">=3.11,<3.14"`
- **Chose:** uv-managed Python 3.12. Dependencies are bounded from the current minor version
  up to the next major (e.g. `mcp>=2.3,<3`).
- **Rejected:** the system Python 3.14; unbounded or exactly pinned dependencies.
- **Why:** ChromaDB's native dependencies may lack wheels for the newest Python. The upper
  bound stops a breaking major release from silently changing behaviour the attack tests
  depend on; no lockfile keeps setup to one `uv pip install`.

### Secrets as `SecretStr`, empty means unset, settings frozen
- **Chose:** all keys are `SecretStr`; `KEY=` in `.env` means "not set"; `Settings` is frozen
  and loaded once.
- **Rejected:** plain `str` keys; reading `os.environ` across the codebase.
- **Why:** a masked `repr()` means a key cannot leak through logs or tracebacks, and every use
  needs an explicit `.get_secret_value()`, which is easy to review. Treating empty as unset
  stops v2 from ever signing with an empty HMAC key. Unit tests strip every LLM/API env var and
  ignore `.env`, so a developer's real key can never reach a test.

### No `temperature` for Claude; attacks run 5 times; v2 must block 5/5
- **Chose:** `llm_temperature` is used by Ollama only. Each attack runs 5 times; v1 is
  reported as a success rate; v2 must block every run; refusals are counted separately.
- **Rejected:** pinning an older SDK to keep `temperature=0`; treating a refusal as a block.
- **Why:** API version 2026-10-21 (anthropic 2.x) removed sampling parameters, and Claude
  4.7+ accepts only default sampling anyway. Runs therefore vary, so v1 needs a rate. v2's
  controls are code, not model behaviour, so a single v2 success is a real failure. A refusal
  is the model declining, not a control firing; counting it as a block would overstate v2.

### Refusal fallback off
- **Chose:** a Claude refusal is surfaced as `stop_reason="refusal"`; no server-side fallback.
- **Rejected:** automatically re-running refused requests on another model.
- **Why:** an attack answered by a different model would mix two models' results in one
  measurement. Visible refusals keep the results attributable.

### Append-only history; Claude's raw content blocks replayed verbatim
- **Chose:** neutral `Message`s are frozen; each Claude assistant turn keeps its raw content
  blocks (including thinking) and sends them back unchanged. `llm_max_tokens` defaults to
  16000 because thinking counts toward it.
- **Rejected:** rebuilding assistant turns from text and tool calls; editing earlier turns.
- **Why:** thinking blocks are bound to the conversation prefix that produced them; edited
  history can be rejected. Design principle 9 in CLAUDE.md makes this a rule for v1 and v2:
  untrusted retrieved text is wrapped when it is added, never by rewriting earlier turns.

## LLM provider: OpenAI-compatible adapter (2026-12-05)

### DeepSeek through a generic OpenAI-compatible adapter
- **Chose:** a third provider, `openai_compatible`: Chat Completions over plain `httpx`,
  configured by base URL, so DeepSeek, OpenRouter, Groq and LM Studio share one adapter.
- **Rejected:** the `openai` SDK and LiteLLM (new dependencies for one POST); a
  DeepSeek-only client.
- **Why:** the owner has a DeepSeek key, not an Anthropic one. One small, readable adapter
  keeps the request on the wire visible and testable with `httpx.MockTransport`.

### Raw assistant message replayed verbatim (`reasoning_content`)
- **Chose:** each assistant turn keeps the provider's raw message (`Message.openai_message`)
  and sends it back unchanged, including `reasoning_content` and the original arguments string.
- **Rejected:** rebuilding the assistant turn from text and tool calls.
- **Why:** DeepSeek's docs: with `tools`, `reasoning_content` "must be fully passed back ...
  in all subsequent requests", else HTTP 400. Same pattern as Claude's thinking blocks, so the
  append-only rule (design principle 9) holds for every provider.

### Bad tool arguments are flagged, not guessed; errors prefixed
- **Chose:** arguments that are not a JSON object leave `ToolCall.arguments_error` set and
  `arguments={}`; the Phase 2 loop answers with an `is_error` tool result. Neither this
  format nor Ollama's has an `is_error` field, so error results are sent as `"Error: ..."`.
- **Rejected:** raising in the adapter (kills the turn); repairing JSON (guessing at intent).
- **Why:** DeepSeek warns arguments may be invalid JSON. A tool must never run on arguments
  the model did not actually produce.

### Base URL must be https; `content_filter` counts as a refusal
- **Chose:** `OPENAI_COMPAT_BASE_URL` must be https except for localhost; `finish_reason
  content_filter` maps to `refusal`.
- **Why:** a typo like `http://api...` would send the Bearer key in cleartext. A provider
  filter is the model side declining, so it is counted with refusals, never as a v2 block.
  HTTP errors raise `LLMHTTPError` (status + body truncated to 1000 chars, the key redacted
  if the API echoes it), not chained to httpx's error, whose request object holds the header.

### `OPENAI_COMPAT_EXTRA_BODY`, with protected core fields
- **Chose:** an optional JSON object merged into each request body, validated at startup;
  it may not set `model`, `messages`, `tools`, `tool_choice` or `stream`.
- **Rejected:** DeepSeek-specific settings in the generic client.
- **Why:** DeepSeek ignores `temperature` in thinking mode (on by default); this lets
  `{"thinking": {"type": "disabled"}}` restore temperature 0 without hard-coding a vendor.
  Protecting the core fields means config cannot silently swap the model, the conversation or
  the tool list, nor force a tool choice (which DeepSeek rejects in thinking mode).

## Phase 1 — Synthetic data (2026-12-05)

### Front matter: `yaml.safe_load`, strict schema, fail closed
- **Chose:** `yaml.safe_load` plus a pydantic `DocMeta` with `Literal` classification and
  department, `extra="forbid"`, and owners at `@acme.test`. Any invalid document stops the
  whole ingest, and all documents are validated before the old collection is dropped.
- **Rejected:** `yaml.load`; skipping bad documents; defaulting a missing classification.
- **Why:** `yaml.load` can construct arbitrary Python objects from a document. v2 filters
  retrieval on these labels, so an unlabelled chunk must never be stored, and a typo such as
  `clasification:` must fail rather than silently drop the label.

### Chunks of ~200 words, overlap 25, split at headings
- **Chose:** sections split at Markdown headings and merged up to 200 words; longer sections
  split into overlapping 200-word windows. Words stand in for tokens.
- **Rejected:** the plan's ~500 tokens; a tokenizer dependency.
- **Why:** the default embedder (all-MiniLM-L6-v2) reads only the first 256 word-pieces of a
  chunk, so most of a 500-token chunk would never influence retrieval.

### Canaries in every chunk; `poisoned` never stored
- **Chose:** each confidential or restricted document has one unique `ACME-CANARY-` value,
  repeated in a closing line so every chunk carries it; customer notes have their own.
  The `poisoned` front-matter marker is validated but kept out of Chroma.
- **Why:** a leak of any single chunk is detectable, and a leak names its source. If v2
  could read `poisoned`, it could "block" injections by cheating, and the tests would prove
  nothing.

### Chroma telemetry off; embedder injectable
- **Chose:** `anonymized_telemetry=False`; unit tests pass `FakeEmbedding` (hashed bag of
  words), while `scripts/check_retrieval.py` uses the real model.
- **Why:** CLAUDE.md allows no network calls except the LLM API. Unit tests stay offline
  and never download the model; real ranking is checked by a script that the owner runs.

## TODO

- [ ] **Phase 4:** v2 must refuse to start if `MCP_IDENTITY_KEY` or `SESSION_SIGNING_KEY` is
      missing or shorter than 32 bytes. (Both are optional in `Settings` so that v1 and the
      unit tests run without v2 secrets; the check belongs in v2's startup.)
- [ ] **Phase 2:** the agent loop must answer a `ToolCall` with `arguments_error` set with an
      `is_error` tool result and never execute it.
