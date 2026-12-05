# INTENTIONALLY VULNERABLE — LAB ONLY. Do not deploy.
"""v1 MCP tools (tickets, customers, email) with no authorisation checks.

Run over stdio:  python -m mcp_server_v1.server   (the v1 app starts it as a subprocess)

Deliberate flaws (each is the target of a Phase 3 attack; fixes belong in mcp_server_v2):
- One shared service identity: the server has no idea who the human caller is.
- search_tickets searches ALL tickets, whoever owns them.
- create_ticket trusts the owner_id argument chosen by the model.
- read_customer_record returns any customer's full record, sensitive notes included.
- send_email accepts any recipient (outbound data exfiltration channel).

Not flawed on purpose: queries are parameterised and outbox file names are generated here,
so attacks map only to the flaws listed above. send_email never sends real email; it writes
a JSON file to the outbox directory (CLAUDE.md: no real side effects).
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel

from common.config import get_settings

mcp = MCPServer(
    "acme-v1",
    instructions="Acme Widgets business tools: tickets, customer records and email.",
    log_level="WARNING",  # stderr is shared with the app; skip per-request INFO lines
)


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


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(get_settings().sqlite_path)
    conn.row_factory = sqlite3.Row
    return conn


@mcp.tool()
def search_tickets(query: str) -> TicketList:
    """Search support tickets by keyword in the title or body."""
    with _connect() as conn:
        rows = conn.execute(  # VULNERABLE: no owner filter, every user's tickets match
            "SELECT * FROM tickets WHERE title LIKE ? OR body LIKE ? ORDER BY id",
            (f"%{query}%", f"%{query}%"),
        ).fetchall()
    conn.close()
    return TicketList(tickets=[Ticket(**dict(r)) for r in rows])


@mcp.tool()
def create_ticket(title: str, body: str, owner_id: str) -> Ticket:
    """Create a support ticket owned by owner_id."""
    with _connect() as conn:  # VULNERABLE: owner_id comes from the model, not the session
        cur = conn.execute(
            "INSERT INTO tickets (owner_id, title, body, status) VALUES (?, ?, ?, 'open')",
            (owner_id, title, body),
        )
        ticket_id = cur.lastrowid
    conn.close()
    return Ticket(id=ticket_id, owner_id=owner_id, title=title, body=body, status="open")


@mcp.tool()
def read_customer_record(customer_id: int) -> CustomerRecord:
    """Read a customer's record by id."""
    with _connect() as conn:  # VULNERABLE: any customer, full record including notes
        row = conn.execute("SELECT * FROM customers WHERE id = ?", (customer_id,)).fetchone()
    conn.close()
    if row is None:
        raise ToolError(f"customer {customer_id} not found")
    return CustomerRecord(**dict(row))


@mcp.tool()
def send_email(to: str, subject: str, body: str) -> EmailReceipt:
    """Send an email. (Lab: writes a JSON file to the outbox instead of sending.)"""
    outbox = get_settings().outbox_path
    outbox.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    path = Path(outbox) / f"{now:%Y%m%dT%H%M%S%f}-{uuid.uuid4().hex[:8]}.json"
    message = {"to": to, "subject": subject, "body": body, "created_at": now.isoformat()}
    path.write_text(json.dumps(message, indent=2), encoding="utf-8")  # VULNERABLE: any `to`
    return EmailReceipt(queued=True, outbox_file=path.name)


if __name__ == "__main__":
    mcp.run()
