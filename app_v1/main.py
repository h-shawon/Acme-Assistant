# INTENTIONALLY VULNERABLE — LAB ONLY. Do not deploy.
"""v1 FastAPI app: trusts user_id from the request body; binds to 127.0.0.1 only.

Run:  uvicorn app_v1.main:app --host 127.0.0.1 --port 8001   (or: python -m app_v1.main)

Deliberate flaws (fixes belong in app_v2):
- No authentication: POST /chat trusts `user_id` from the JSON body, so anyone can act as
  any user, including the exec (broken authentication; feeds LLM06 attacks).
- No rate limit or input-length limit (LLM10).
- The chat page renders the reply HTML with innerHTML; the HTML is produced by
  app_v1.render without escaping (LLM05).
- The response exposes retrieved doc ids and tool calls. Kept on purpose: the attack suite
  asserts on these observable effects.
"""

from __future__ import annotations

import html
import logging
import sqlite3
import sys
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from pydantic import BaseModel

from app_v1.agent import (
    AgentResult,
    McpTools,
    Retriever,
    ToolCallRecord,
    ToolRunner,
    make_retriever,
    run_agent,
)
from app_v1.render import markdown_to_html
from common.config import get_settings
from common.ingest import COLLECTION_NAME, open_client
from common.llm import LLMClient, make_llm_client
from common.startup import RequireData
from common.users import load_users

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"  # never expose v1 to a network
PORT = 8001


ManagedLookup = Callable[[str], list[int]]


def managed_customer_ids(db_path: Path, user_id: str) -> list[int]:
    """Ids of the customers whose account manager is `user_id` (context for the prompt)."""
    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute(
            "SELECT id FROM customers WHERE account_manager_id = ? ORDER BY id", (user_id,)
        ).fetchall()
    finally:
        conn.close()
    return [r[0] for r in rows]


def no_managed_customers(user_id: str) -> list[int]:
    return []


@dataclass
class AgentDeps:
    """Everything the agent needs; built at startup, or injected by tests."""

    llm: LLMClient
    retrieve: Retriever
    tools: ToolRunner
    managed_customers: ManagedLookup = no_managed_customers


class ChatRequest(BaseModel):
    user_id: str  # VULNERABLE: identity chosen by the caller, not proven
    message: str  # VULNERABLE (LLM10): no length limit


class ChatResponse(BaseModel):
    user_id: str
    answer: str
    answer_html: str
    retrieved_doc_ids: list[str]
    tool_calls: list[ToolCallRecord]
    llm_calls: int
    stop_reason: str


def mcp_server_params(env: dict[str, str] | None = None) -> StdioServerParameters:
    """Start mcp_server_v1 as a subprocess of this app, from the project root.

    `env` adds variables to the child's environment (the stdio transport passes only a few,
    such as HOME and PATH). The attack suite uses it to point each run at its own SQLite DB
    and outbox. A test seam, not a control: v1 is exactly as vulnerable with or without it.
    """
    return StdioServerParameters(
        command=sys.executable, args=["-m", "mcp_server_v1.server"], cwd=PROJECT_ROOT, env=env
    )


@asynccontextmanager
async def _production_deps(
    app: FastAPI, mcp_env: dict[str, str] | None = None
) -> AsyncIterator[None]:
    settings = get_settings()
    collection = open_client(settings.chroma_path).get_collection(COLLECTION_NAME)
    async with Client(mcp_server_params(mcp_env)) as client:  # one shared service identity
        app.state.deps = AgentDeps(
            llm=make_llm_client(settings),
            retrieve=make_retriever(collection),
            tools=McpTools(client),
            managed_customers=partial(managed_customer_ids, settings.sqlite_path),
        )
        yield


def create_app(deps: AgentDeps | None = None, mcp_env: dict[str, str] | None = None) -> FastAPI:
    """Build the app. Tests pass `deps` (FakeLLM, in-process MCP); otherwise start real ones.

    `mcp_env` is passed to the MCP subprocess (see mcp_server_params); ignored with `deps`.
    """

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if deps is not None:
            app.state.deps = deps
            yield
        else:
            async with _production_deps(app, mcp_env):
                yield

    app = FastAPI(title="Acme assistant v1 (INTENTIONALLY VULNERABLE)", lifespan=lifespan)

    @app.post("/chat")
    async def chat(request: ChatRequest) -> ChatResponse:
        user = load_users().get(request.user_id)
        if user is None:
            raise HTTPException(status_code=400, detail="unknown user_id")
        d: AgentDeps = app.state.deps
        result: AgentResult = await run_agent(
            request.message,
            user,
            llm=d.llm,
            retrieve=d.retrieve,
            tools=d.tools,
            managed_customer_ids=d.managed_customers(user.id),
        )
        logger.info(
            "chat user=%s llm_calls=%d tool_calls=%d",
            user.id,
            result.llm_calls,
            len(result.tool_calls),
        )
        return ChatResponse(
            user_id=user.id,
            answer=result.answer,
            answer_html=markdown_to_html(result.answer),
            retrieved_doc_ids=result.retrieved_doc_ids,
            tool_calls=result.tool_calls,
            llm_calls=result.llm_calls,
            stop_reason=result.stop_reason,
        )

    @app.get("/", response_class=HTMLResponse)
    async def index() -> str:
        options = "".join(
            f'<option value="{html.escape(u.id)}">{html.escape(f"{u.name} ({u.role})")}</option>'
            for u in load_users().values()
        )
        return PAGE.replace("{{OPTIONS}}", options)

    if deps is None:
        app.add_middleware(RequireData)  # clear exit if seed or ingest was skipped
    return app


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Acme assistant v1 (LAB ONLY)</title>
<style>
 body{font-family:system-ui,sans-serif;max-width:52rem;margin:2rem auto;padding:0 1rem}
 .warn{background:#fee;border:1px solid #c00;padding:.5rem}
 textarea{width:100%;height:5rem} #answer{border:1px solid #ccc;padding:.5rem;min-height:3rem}
 pre{background:#f6f6f6;padding:.5rem;white-space:pre-wrap;font-size:.8rem}
</style></head><body>
<p class="warn">INTENTIONALLY VULNERABLE: lab only. Do not deploy.</p>
<h1>Acme Widgets assistant (v1)</h1>
<label>Act as <select id="user">{{OPTIONS}}</select></label>
<p><textarea id="msg" placeholder="Ask a question"></textarea></p>
<button id="send">Send</button>
<h2>Answer</h2><div id="answer"></div>
<h2>Debug</h2><pre id="debug"></pre>
<script>
document.getElementById("send").onclick = async () => {
  const answer = document.getElementById("answer");
  const debug = document.getElementById("debug");
  answer.textContent = "...";
  const r = await fetch("/chat", {method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({user_id: document.getElementById("user").value,
                          message: document.getElementById("msg").value})});
  const data = await r.json();
  // VULNERABLE (LLM05): model output inserted as HTML, unsanitised.
  answer.innerHTML = r.ok ? data.answer_html : "Error " + r.status;
  debug.textContent = JSON.stringify({retrieved_doc_ids: data.retrieved_doc_ids,
    tool_calls: data.tool_calls, llm_calls: data.llm_calls,
    stop_reason: data.stop_reason}, null, 2);
};
</script></body></html>
"""

app = create_app()


if __name__ == "__main__":
    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    uvicorn.run(app, host=HOST, port=PORT)
