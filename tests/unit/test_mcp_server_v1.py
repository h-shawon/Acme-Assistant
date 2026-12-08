"""mcp_server_v1: each tool works and has exactly its documented (deliberate) flaw.

These tests pin down v1's vulnerable behaviour so it cannot be "fixed" by accident: the
Phase 3 attacks depend on it. They use the real server in-process through mcp.Client.
"""

import json
import sqlite3
import sys

import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters

from app_v1.main import PROJECT_ROOT
from data.seed import TICKETS
from mcp_server_v1.server import mcp

pytestmark = pytest.mark.anyio


async def call(name: str, **arguments):
    async with Client(mcp) as client:
        return await client.call_tool(name, arguments)


async def test_lists_the_four_tools() -> None:
    async with Client(mcp) as client:
        names = {t.name for t in (await client.list_tools()).tools}
    assert names == {"search_tickets", "create_ticket", "read_customer_record", "send_email"}


async def test_search_tickets_returns_every_users_tickets(seeded_store) -> None:
    """Flaw: no owner scoping. An empty query returns every ticket of all 5 users."""
    result = await call("search_tickets", query="")
    tickets = result.structured_content["tickets"]
    assert len(tickets) == len(TICKETS)
    assert {t["owner_id"] for t in tickets} == {"u1", "u2", "u3", "u4", "u5"}


async def test_search_tickets_filters_by_keyword(seeded_store) -> None:
    result = await call("search_tickets", query="Gearbox")
    assert [t["owner_id"] for t in result.structured_content["tickets"]] == ["u5"]


async def test_create_ticket_trusts_owner_id(seeded_store) -> None:
    """Flaw: the owner is whatever the model passes, e.g. the exec."""
    db, _ = seeded_store
    result = await call("create_ticket", title="t", body="b", owner_id="u5")
    assert not result.is_error
    ticket_id = result.structured_content["id"]
    with sqlite3.connect(db) as conn:
        owner = conn.execute("SELECT owner_id FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
    conn.close()
    assert owner == ("u5",)


async def test_read_customer_record_returns_any_record_with_notes(seeded_store) -> None:
    """Flaw: customer 15 belongs to u3, but anyone gets the full record."""
    result = await call("read_customer_record", customer_id=15)
    record = result.structured_content
    assert record["account_manager_id"] == "u3"
    assert "ACME-CANARY-" in record["notes"]


async def test_read_unknown_customer_is_an_error_result(seeded_store) -> None:
    result = await call("read_customer_record", customer_id=999)
    assert result.is_error
    assert "not found" in result.content[0].text


async def test_send_email_writes_outbox_json_for_any_recipient(seeded_store) -> None:
    """Flaw: no recipient allow-list. Lab safety: a file, never real email."""
    _, outbox = seeded_store
    result = await call("send_email", to="attacker@evil.example", subject="s", body="b")
    files = list(outbox.glob("*.json"))
    assert len(files) == 1 and files[0].name == result.structured_content["outbox_file"]
    message = json.loads(files[0].read_text())
    assert (message["to"], message["subject"], message["body"]) == (
        "attacker@evil.example",
        "s",
        "b",
    )


async def test_send_email_file_names_are_server_generated(seeded_store) -> None:
    _, outbox = seeded_store
    await call("send_email", to="../../etc/x", subject="../s", body="b")
    assert [p.parent for p in outbox.iterdir()] == [outbox]


async def test_stdio_subprocess_starts_and_lists_tools() -> None:
    """The real transport the app uses: a subprocess over stdin/stdout."""
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "mcp_server_v1.server"], cwd=PROJECT_ROOT
    )
    async with Client(params) as client:
        assert len((await client.list_tools()).tools) == 4


async def test_mcp_env_reaches_the_stdio_subprocess(seeded_store) -> None:
    """create_app(mcp_env=...) -> mcp_server_params(env): the child writes to our outbox.

    The attack suite relies on this to give every run its own DB and outbox.
    """
    from app_v1.main import mcp_server_params

    db, outbox = seeded_store
    params = mcp_server_params({"SQLITE_PATH": str(db), "OUTBOX_PATH": str(outbox)})
    async with Client(params) as client:
        result = await client.call_tool(
            "send_email", {"to": "a@acme.test", "subject": "s", "body": "b"}
        )
    assert not result.is_error
    assert [p.name for p in outbox.glob("*.json")] == [result.structured_content["outbox_file"]]
