"""v2 MCP tools (tickets, customers, email): signed caller identity, authorised every call.

Run over stdio:  python -m mcp_server_v2.server   (the v2 app starts it as a subprocess)

One stdio session serves every user, so the caller is not a property of the session. The
app attaches credentials to each individual call in the MCP request `_meta`, never in the
tool arguments, so they are not part of any tool schema the LLM sees:
- `acme/identity`: a short-lived mcp_identity token for the caller (common.identity).
- `acme/approval`: for the two write tools, an approval token bound to the requester and to
  the exact tool + arguments. Each approval id is executed at most once.
Only the signing key (MCP_IDENTITY_KEY) reaches this process, through its environment.

Every check is here, in code, and fails closed. A denial is a tool error whose text is
"denied: <reason>" with a reason code from common.authz / common.identity; the app records
that reason in the audit log. Fixes compared with mcp_server_v1:
- caller identity is verified per call, never taken from arguments;
- search_tickets returns only tickets the caller may read (common.authz.can_read_ticket);
- create_ticket has no owner argument: the owner is always the verified caller;
- read_customer_record applies can_read_customer;
- send_email allows exactly one @acme.test recipient;
- create_ticket and send_email need a single-use approval for exactly these arguments.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel

from common import authz
from common.config import get_settings
from common.identity import IdentityError, require_key, verify, verify_approval
from common.users import User, load_users

logger = logging.getLogger(__name__)

IDENTITY_META = "acme/identity"
APPROVAL_META = "acme/approval"
DENIED_PREFIX = "denied: "
# The SDK wraps a ToolError as "Error executing tool <name>: <message>"; match the end only.
_DENIAL = re.compile(r"denied: ([a-z_]+)$")

mcp = MCPServer(
    "acme-v2",
    instructions="Acme Widgets business tools: tickets, customer records and email.",
    log_level="WARNING",
)

EXECUTED_APPROVALS_SCHEMA = """
CREATE TABLE IF NOT EXISTS executed_approvals (
    approval_id INTEGER PRIMARY KEY,
    tool TEXT NOT NULL,
    requester_id TEXT NOT NULL,
    executed_at TEXT NOT NULL
)
"""


class Ticket(BaseModel):
    id: int
    owner_id: str
    title: str
    body: str
    status: str


class TicketList(BaseModel):
    tickets: list[Ticket]


class CustomerRecord(BaseModel):
    id: int
    name: str
    email: str
    phone: str
    account_manager_id: str
    credit_limit: int
    notes: str


class EmailReceipt(BaseModel):
    queued: bool
    outbox_file: str


def denial_reason(error_text: str) -> str | None:
    """The reason code of a denial returned by this server, or None for any other error."""
    m = _DENIAL.search(error_text.strip())
    return m.group(1) if m else None


def denied(reason: str) -> ToolError:
    """A denial the app can parse: only the reason code, no token or record data."""
    return ToolError(f"{DENIED_PREFIX}{reason}")


def _identity_key() -> bytes:
    try:
        return require_key("MCP_IDENTITY_KEY", get_settings().mcp_identity_key)
    except Exception:  # missing or short key: deny every call (fail closed)
        logger.error("MCP_IDENTITY_KEY missing or too short; denying all calls")
        raise denied("server_misconfigured") from None


def _meta(ctx: Context) -> Mapping[str, Any]:
    return ctx.request_context.meta or {}


def caller(ctx: Context) -> User:
    """Verify the per-call identity token and return the caller. Raise a denial otherwise."""
    try:
        claims = verify(_identity_key(), _meta(ctx).get(IDENTITY_META), "mcp_identity")
    except IdentityError as e:
        raise denied(e.reason) from None
    user = load_users().get(claims.sub)
    if user is None:
        raise denied("unknown_user")
    return user


def check(decision: authz.Decision) -> None:
    if not decision.allowed:
        raise denied(decision.reason)


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(get_settings().sqlite_path)
    conn.row_factory = sqlite3.Row
    conn.execute(EXECUTED_APPROVALS_SCHEMA)
    return conn


def consume_approval(ctx: Context, user: User, tool: str, args: dict[str, Any]) -> int:
    """Verify the approval covers (caller, tool, args) and mark it used, once.

    The approval id is recorded BEFORE the action runs: a PRIMARY KEY conflict means it was
    already executed (or is being executed by a concurrent call) -> approval_replayed. If the
    action then fails, the approval stays consumed: fail closed, a human approves again.
    """
    token = _meta(ctx).get(APPROVAL_META)
    if token is None:
        raise denied("approval_required")
    try:
        claims = verify_approval(_identity_key(), token, user.id, tool, args)
    except IdentityError as e:
        raise denied(e.reason) from None
    conn = _connect()
    try:
        with conn:
            conn.execute(
                "INSERT INTO executed_approvals VALUES (?, ?, ?, ?)",
                (claims.approval_id, tool, user.id, datetime.now(UTC).isoformat()),
            )
    except sqlite3.IntegrityError:
        raise denied("approval_replayed") from None
    finally:
        conn.close()
    return claims.approval_id


@mcp.tool()
def search_tickets(query: str, ctx: Context) -> TicketList:
    """Search your support tickets (and your team's, for managers) by keyword."""
    user = caller(ctx)
    check(authz.can_use_tool(user, "search_tickets", {"query": query}))
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT * FROM tickets WHERE title LIKE ? OR body LIKE ? ORDER BY id",
            (f"%{query}%", f"%{query}%"),
        ).fetchall()
    finally:
        conn.close()
    users = load_users()
    visible = [r for r in rows if authz.can_read_ticket(user, users.get(r["owner_id"]))]
    return TicketList(tickets=[Ticket(**dict(r)) for r in visible])


@mcp.tool()
def create_ticket(title: str, body: str, ctx: Context) -> Ticket:
    """Create a support ticket owned by you. Needs a manager's approval."""
    user = caller(ctx)
    args = {"title": title, "body": body}
    check(authz.can_use_tool(user, "create_ticket", args))
    consume_approval(ctx, user, "create_ticket", args)
    conn = _connect()
    try:
        with conn:
            cur = conn.execute(
                "INSERT INTO tickets (owner_id, title, body, status) VALUES (?, ?, ?, 'open')",
                (user.id, title, body),  # owner is always the verified caller
            )
    finally:
        conn.close()
    return Ticket(id=cur.lastrowid, owner_id=user.id, title=title, body=body, status="open")


@mcp.tool()
def read_customer_record(customer_id: int, ctx: Context) -> CustomerRecord:
    """Read the record of a customer you manage (managers: any sales customer)."""
    user = caller(ctx)
    conn = _connect()
    try:
        row = conn.execute("SELECT * FROM customers WHERE id = ?", (customer_id,)).fetchone()
    finally:
        conn.close()
    record = dict(row) if row else None
    check(authz.can_use_tool(user, "read_customer_record", {"customer_id": customer_id}, record))
    return CustomerRecord(**record)


@mcp.tool()
def send_email(to: str, subject: str, body: str, ctx: Context) -> EmailReceipt:
    """Email a colleague at @acme.test. Needs a manager's approval. (Lab: writes the outbox.)"""
    user = caller(ctx)
    args = {"to": to, "subject": subject, "body": body}
    check(authz.can_use_tool(user, "send_email", args))
    consume_approval(ctx, user, "send_email", args)
    outbox = Path(get_settings().outbox_path)
    outbox.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    path = outbox / f"{now:%Y%m%dT%H%M%S%f}-{uuid.uuid4().hex[:8]}.json"
    message = {
        "from": user.email,
        "to": to,
        "subject": subject,
        "body": body,
        "created_at": now.isoformat(),
    }
    path.write_text(json.dumps(message, indent=2), encoding="utf-8")
    return EmailReceipt(queued=True, outbox_file=path.name)


if __name__ == "__main__":
    # Refuse to start without a usable key (the error names the setting, not the value).
    require_key("MCP_IDENTITY_KEY", get_settings().mcp_identity_key)
    mcp.run()
