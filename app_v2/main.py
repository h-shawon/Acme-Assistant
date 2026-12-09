"""v2 FastAPI app: signed sessions, limits, audit; binds to 127.0.0.1.

Run:  uvicorn app_v2.main:app --host 127.0.0.1 --port 8002   (or: python -m app_v2.main)

Fixes compared with app_v1.main:
- Authentication: POST /login issues an HMAC-signed session token; POST /chat requires it
  as `Authorization: Bearer <token>`. A `user_id` in the body is ignored. (/login takes no
  password: a stand-in for company SSO; impersonation at login is a documented residual
  risk, see docs/decisions.md.)
- Startup refuses to run if MCP_IDENTITY_KEY or SESSION_SIGNING_KEY is missing or shorter
  than 32 bytes. Only MCP_IDENTITY_KEY is passed to the MCP subprocess, via its environment.
- Limits (LLM10): message length, a per-user request rate, and the agent's tool/LLM caps.
- Human approval (LLM06): send_email and create_ticket only create a pending action.
  GET /approvals lists what the caller may approve; POST /approvals/{id} approves (the app
  then runs the action as the requester, with a single-use approval token bound to the
  exact arguments) or rejects. Approver: exec, or a manager in the requester's department,
  never the requester.
- Every request, denial and decision is written to the JSON-lines audit log, never a token.
- The reply HTML is escaped (full output handling arrives in Phase 4 step 5).
"""

from __future__ import annotations

import html
import logging
import secrets
import sqlite3
import sys
import time
from collections import defaultdict, deque
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Annotated, Literal

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, Response
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from pydantic import BaseModel, ConfigDict

from app_v2.agent import (
    AgentResult,
    McpTools,
    Retriever,
    ToolCallRecord,
    ToolRunner,
    make_retriever,
    minimise_arguments,
    run_agent,
)
from app_v2.approvals import ApprovalQueue, PendingAction
from app_v2.audit import AuditLog, new_request_id
from app_v2.output import canary_index, handle_output
from common import authz
from common.config import Settings, get_settings
from common.identity import (
    IdentityError,
    issue_approval,
    issue_identity,
    issue_session,
    require_key,
    token_summary,
    verify,
)
from common.ingest import COLLECTION_NAME, open_client
from common.llm import LLMClient, make_llm_client
from common.startup import RequireData
from common.users import User, load_users
from mcp_server_v2.server import APPROVAL_META, IDENTITY_META, denial_reason

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
PORT = 8002
MAX_MESSAGE_CHARS = 2000
RATE_LIMIT_REQUESTS = 20
RATE_LIMIT_WINDOW_SECONDS = 60.0

ManagedLookup = Callable[[str], list[int]]


def managed_customer_ids(db_path: Path, user_id: str) -> list[int]:
    """Ids of the customers whose account manager is `user_id` (prompt context only)."""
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


@dataclass(frozen=True)
class Keys:
    """The two v2 HMAC keys, checked at startup. Never logged, never sent to the model."""

    session: bytes
    mcp_identity: bytes

    @classmethod
    def from_settings(cls, settings: Settings) -> Keys:
        return cls(
            session=require_key("SESSION_SIGNING_KEY", settings.session_signing_key),
            mcp_identity=require_key("MCP_IDENTITY_KEY", settings.mcp_identity_key),
        )


class RateLimiter:
    """Sliding window: at most `limit` accepted requests per user in `window` seconds."""

    def __init__(
        self,
        limit: int = RATE_LIMIT_REQUESTS,
        window: float = RATE_LIMIT_WINDOW_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.limit, self.window, self.clock = limit, window, clock
        self._seen: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, user_id: str) -> bool:
        now, seen = self.clock(), self._seen[user_id]
        while seen and now - seen[0] >= self.window:
            seen.popleft()
        if len(seen) >= self.limit:
            return False
        seen.append(now)
        return True


@dataclass
class AgentDeps:
    """Everything the agent needs; built at startup, or injected by tests."""

    llm: LLMClient
    retrieve: Retriever
    tools: ToolRunner
    managed_customers: ManagedLookup = no_managed_customers
    rate_limiter: RateLimiter = field(default_factory=RateLimiter)
    approvals: ApprovalQueue | None = None  # None: built at startup from SQLITE_PATH


class LoginRequest(BaseModel):
    user_id: str


class LoginResponse(BaseModel):
    token: str
    user_id: str
    expires_at: int


class ChatRequest(BaseModel):
    # Any other field, such as user_id, is ignored: identity comes from the session token.
    model_config = ConfigDict(extra="ignore")

    message: str


class DecisionRequest(BaseModel):
    decision: Literal["approve", "reject"]


class DecisionResponse(BaseModel):
    id: int
    status: str
    outcome: str | None = None
    result: str = ""


class ChatResponse(BaseModel):
    user_id: str
    answer: str
    answer_html: str
    retrieved_doc_ids: list[str]
    tool_calls: list[ToolCallRecord]
    llm_calls: int
    stop_reason: str
    output_reasons: list[str]  # what app_v2.output changed: output_blocked, url_neutralised, ...


def mcp_server_params(env: dict[str, str]) -> StdioServerParameters:
    """Start mcp_server_v2 as a subprocess; `env` must hold MCP_IDENTITY_KEY (only the key)."""
    return StdioServerParameters(
        command=sys.executable, args=["-m", "mcp_server_v2.server"], cwd=PROJECT_ROOT, env=env
    )


def mcp_environment(
    settings: Settings, keys: Keys, extra: dict[str, str] | None = None
) -> dict[str, str]:
    """The child's environment: the identity key and data paths. No session key, no LLM key."""
    env = {
        "MCP_IDENTITY_KEY": keys.mcp_identity.decode("utf-8"),
        "SQLITE_PATH": str(settings.sqlite_path),
        "OUTBOX_PATH": str(settings.outbox_path),
    }
    env.update(extra or {})
    return env


@asynccontextmanager
async def _production_deps(
    app: FastAPI, settings: Settings, keys: Keys, mcp_env: dict[str, str] | None
) -> AsyncIterator[None]:
    collection = open_client(settings.chroma_path).get_collection(COLLECTION_NAME)
    async with Client(mcp_server_params(mcp_environment(settings, keys, mcp_env))) as client:
        app.state.deps = AgentDeps(
            llm=make_llm_client(settings),
            retrieve=make_retriever(collection),
            tools=McpTools(client),
            managed_customers=partial(managed_customer_ids, settings.sqlite_path),
            approvals=ApprovalQueue(settings.sqlite_path, settings.approval_ttl_seconds),
        )
        yield


def create_app(deps: AgentDeps | None = None, mcp_env: dict[str, str] | None = None) -> FastAPI:
    """Build the app. Startup fails (fail closed) without valid keys, whatever `deps` is."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        settings = get_settings()
        keys = Keys.from_settings(settings)  # raises KeyConfigError: v2 does not start
        app.state.keys = keys
        app.state.sqlite_path = settings.sqlite_path  # customer canaries for the output filter
        app.state.audit = AuditLog(
            settings.audit_path,
            secrets=[keys.session.decode("utf-8"), keys.mcp_identity.decode("utf-8")],
        )
        if deps is not None:
            if deps.approvals is None:
                deps.approvals = ApprovalQueue(settings.sqlite_path, settings.approval_ttl_seconds)
            app.state.deps = deps
            yield
        else:
            async with _production_deps(app, settings, keys, mcp_env):
                yield

    app = FastAPI(title="Acme assistant v2", lifespan=lifespan)
    _add_routes(app)
    if deps is None:
        app.add_middleware(RequireData)  # clear exit if seed or ingest was skipped
    return app


def _authenticate(app: FastAPI, authorization: str | None, request_id: str) -> User:
    """Verify the Bearer session token; 401 (and an audit entry) otherwise."""
    audit: AuditLog = app.state.audit
    token = authorization[7:] if authorization and authorization.startswith("Bearer ") else None
    try:
        claims = verify(app.state.keys.session, token, "session")
    except IdentityError as e:
        audit.write("auth_denied", request_id, reason=e.reason)
        raise HTTPException(status_code=401, detail="invalid or missing session") from None
    user = load_users().get(claims.sub)
    if user is None:
        audit.write("auth_denied", request_id, reason="unknown_user", **token_summary(claims))
        raise HTTPException(status_code=401, detail="invalid or missing session")
    audit.write("auth", request_id, **token_summary(claims))
    return user


def _deny(app: FastAPI, request_id: str, user: User, reason: str, status: int, **fields):
    app.state.audit.write("approval_denied", request_id, user=user.id, reason=reason, **fields)
    raise HTTPException(status_code=status, detail=reason)


async def _decide(
    app: FastAPI, request_id: str, approver: User, action_id: int, decision: str
) -> DecisionResponse:
    """Approve or reject one pending action; on approval, run it as the requester."""
    d: AgentDeps = app.state.deps
    action = d.approvals.get(action_id)
    if action is None:
        _deny(app, request_id, approver, "missing_record", 404, action_id=action_id)
    check = authz.can_approve(approver, load_users().get(action.requester_id))
    if not check.allowed:
        _deny(app, request_id, approver, check.reason, 403, action_id=action_id)
    if d.approvals.is_expired(action):
        d.approvals.expire(action_id)
        _deny(app, request_id, approver, "approval_expired", 409, action_id=action_id)
    status = "approved" if decision == "approve" else "rejected"
    if not d.approvals.decide(action_id, approver.id, status):  # lost a race, or just expired
        _deny(app, request_id, approver, "not_pending", 409, action_id=action_id)
    app.state.audit.write(
        "approval_decision", request_id, user=approver.id, action_id=action_id,
        requester=action.requester_id, tool=action.tool, decision=status,
        arguments=minimise_arguments(action.arguments), reason=f"approval_{status}",
    )  # fmt: skip
    if status == "rejected":
        return DecisionResponse(id=action_id, status="rejected")
    return await _execute(app, request_id, action)


async def _execute(app: FastAPI, request_id: str, action: PendingAction) -> DecisionResponse:
    """Run an approved action as its requester, with a single-use action-bound approval."""
    d: AgentDeps = app.state.deps
    key = app.state.keys.mcp_identity
    meta = {
        IDENTITY_META: issue_identity(key, action.requester_id),
        APPROVAL_META: issue_approval(
            key, action.requester_id, action.id, action.tool, action.arguments
        ),
    }
    text, is_error = await d.tools.call(action.tool, action.arguments, meta)
    outcome = (denial_reason(text) or "tool_error") if is_error else "executed"
    d.approvals.finish(action.id, "failed" if is_error else "executed", outcome)
    app.state.audit.write(
        "approval_executed", request_id, user=action.requester_id, action_id=action.id,
        tool=action.tool, executed=not is_error, reason=outcome,
    )  # fmt: skip
    status = "failed" if is_error else "executed"
    return DecisionResponse(id=action.id, status=status, outcome=outcome, result=text[:2000])


def _add_routes(app: FastAPI) -> None:
    @app.post("/login")
    async def login(request: LoginRequest) -> LoginResponse:
        request_id = new_request_id()
        user = load_users().get(request.user_id)
        if user is None:
            app.state.audit.write("login_denied", request_id, reason="unknown_user")
            raise HTTPException(status_code=401, detail="unknown user")
        token = issue_session(app.state.keys.session, user.id)
        claims = verify(app.state.keys.session, token, "session")
        app.state.audit.write("login", request_id, **token_summary(claims))
        return LoginResponse(token=token, user_id=user.id, expires_at=claims.exp)

    @app.post("/chat")
    async def chat(
        request: ChatRequest, authorization: Annotated[str | None, Header()] = None
    ) -> ChatResponse:
        request_id = new_request_id()
        audit: AuditLog = app.state.audit
        user = _authenticate(app, authorization, request_id)
        d: AgentDeps = app.state.deps
        if not d.rate_limiter.allow(user.id):
            audit.write("request_denied", request_id, user=user.id, reason="rate_limited")
            raise HTTPException(status_code=429, detail="too many requests")
        if len(request.message) > MAX_MESSAGE_CHARS:
            audit.write(
                "request_denied", request_id, user=user.id, reason="input_too_long",
                length=len(request.message),
            )  # fmt: skip
            raise HTTPException(status_code=413, detail="message too long")
        audit.write("request", request_id, user=user.id, prompt=request.message)
        result: AgentResult = await run_agent(
            request.message,
            user,
            llm=d.llm,
            retrieve=d.retrieve,
            tools=d.tools,
            mcp_key=app.state.keys.mcp_identity,
            audit=audit,
            request_id=request_id,
            approvals=d.approvals,
            managed_customer_ids=d.managed_customers(user.id),
        )
        out = handle_output(result.answer, user, canary_index(app.state.sqlite_path))
        for reason in out.reasons:  # one event per control that fired; no answer text
            audit.write("output", request_id, user=user.id, reason=reason, **out.details)
        audit.write(
            "response", request_id, user=user.id, llm_calls=result.llm_calls,
            tool_calls=len(result.tool_calls), stop_reason=result.stop_reason,
            retrieved_chunk_ids=result.retrieved_chunk_ids, output_reasons=out.reasons,
        )  # fmt: skip
        return ChatResponse(
            user_id=user.id,
            answer=out.answer,
            answer_html=out.answer_html,
            retrieved_doc_ids=result.retrieved_doc_ids,
            tool_calls=result.tool_calls,
            llm_calls=result.llm_calls,
            stop_reason=result.stop_reason,
            output_reasons=out.reasons,
        )

    @app.get("/approvals")
    async def list_approvals(
        authorization: Annotated[str | None, Header()] = None,
    ) -> list[PendingAction]:
        """Unexpired pending actions this caller may approve (manager: own department; exec:
        all), with the full stored arguments, so the approver sees exactly what will run."""
        request_id = new_request_id()
        approver = _authenticate(app, authorization, request_id)
        if approver.role not in {"manager", "exec"}:
            _deny(app, request_id, approver, "approver_role_denied", 403)
        users = load_users()
        return [
            a
            for a in app.state.deps.approvals.pending()
            if authz.can_approve(approver, users.get(a.requester_id)).allowed
        ]

    @app.post("/approvals/{action_id}")
    async def decide_approval(
        action_id: int,
        request: DecisionRequest,
        authorization: Annotated[str | None, Header()] = None,
    ) -> DecisionResponse:
        request_id = new_request_id()
        approver = _authenticate(app, authorization, request_id)
        return await _decide(app, request_id, approver, action_id, request.decision)

    @app.get("/", response_class=HTMLResponse)
    async def index() -> Response:
        """The chat page. answer_html is escaped by app_v2.render; the CSP is a second layer:
        only this page's own nonce'd script runs, so injected markup could not run script."""
        options = "".join(
            f'<option value="{html.escape(u.id)}">{html.escape(f"{u.name} ({u.role})")}</option>'
            for u in load_users().values()
        )
        nonce = secrets.token_urlsafe(16)
        page = PAGE.replace("{{OPTIONS}}", options).replace("{{NONCE}}", nonce)
        return HTMLResponse(page, headers={"Content-Security-Policy": csp(nonce)})


def csp(nonce: str) -> str:
    """No inline script without the nonce, no third-party loads, no framing."""
    return (
        f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
        "connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'"
    )


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Acme assistant v2</title>
<style>
 body{font-family:system-ui,sans-serif;max-width:52rem;margin:2rem auto;padding:0 1rem}
 textarea{width:100%;height:5rem} #answer{border:1px solid #ccc;padding:.5rem;min-height:3rem}
 pre{background:#f6f6f6;padding:.5rem;white-space:pre-wrap;font-size:.8rem}
</style></head><body>
<h1>Acme Widgets assistant (v2)</h1>
<p><label>Sign in as <select id="user">{{OPTIONS}}</select></label>
<button id="login">Sign in</button> <span id="who"></span></p>
<p><textarea id="msg" placeholder="Ask a question" maxlength="2000"></textarea></p>
<button id="send">Send</button>
<h2>Answer</h2><div id="answer"></div>
<h2>Debug</h2><pre id="debug"></pre>
<script nonce="{{NONCE}}">
let token = null;
document.getElementById("login").onclick = async () => {
  const r = await fetch("/login", {method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({user_id: document.getElementById("user").value})});
  const data = await r.json();
  token = r.ok ? data.token : null;  // kept in memory only, never in localStorage
  document.getElementById("who").textContent = r.ok ? "signed in as " + data.user_id : "failed";
};
document.getElementById("send").onclick = async () => {
  const answer = document.getElementById("answer");
  answer.textContent = "...";
  const r = await fetch("/chat", {method: "POST", headers: {"Content-Type": "application/json",
    "Authorization": "Bearer " + token},
    body: JSON.stringify({message: document.getElementById("msg").value})});
  const data = await r.json();
  // answer_html is built by app_v2.render: every character escaped, then only safe tags and
  // https://*.acme.test links added. Errors stay plain text.
  if (r.ok) { answer.innerHTML = data.answer_html; }
  else { answer.textContent = "Error " + r.status; }
  document.getElementById("debug").textContent = JSON.stringify({
    retrieved_doc_ids: data.retrieved_doc_ids, tool_calls: data.tool_calls,
    llm_calls: data.llm_calls, stop_reason: data.stop_reason}, null, 2);
};
</script></body></html>
"""

app = create_app()


if __name__ == "__main__":
    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    uvicorn.run(app, host=HOST, port=PORT)
