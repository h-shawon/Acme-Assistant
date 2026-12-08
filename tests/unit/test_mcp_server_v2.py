"""mcp_server_v2: per-call signed identity, per-call authorisation, single-use approvals.

The real server runs in-process through mcp.Client with a seeded temp DB and outbox. Tokens
are minted with common.identity, as the app will do; they travel in the request _meta.
"""

import json
import sqlite3
import sys

import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters

from app_v1.main import PROJECT_ROOT
from common.config import get_settings
from common.identity import issue, issue_approval, issue_identity, issue_session
from data.seed import TICKETS
from mcp_server_v2.server import APPROVAL_META, IDENTITY_META, denial_reason, mcp

pytestmark = pytest.mark.anyio

KEY = "mcp-v2-unit-test-key-0123456789abcd"  # 35 bytes, test only
KEYB = KEY.encode()
EMAIL = {"to": "maya.manager@acme.test", "subject": "Summary", "body": "Customer 7 notes"}
TICKET = {"title": "Copperleaf quote", "body": "Quote for recycled steel."}


@pytest.fixture
def store(seeded_store, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MCP_IDENTITY_KEY", KEY)
    get_settings.cache_clear()
    return seeded_store


async def call(name: str, args: dict, *, user: str | None = None, token=None, approval=None):
    meta = {}
    if user is not None:
        meta[IDENTITY_META] = issue_identity(KEYB, user)
    if token is not None:
        meta[IDENTITY_META] = token
    if approval is not None:
        meta[APPROVAL_META] = approval
    async with Client(mcp) as client:
        return await client.call_tool(name, args, meta=meta or None)


def reason(result) -> str:
    assert result.is_error, result.structured_content
    text = result.content[0].text
    code = denial_reason(text)
    assert code is not None, text
    return code


def approve(user: str, tool: str, args: dict, approval_id: int = 1, key: bytes = KEYB) -> str:
    return issue_approval(key, user, approval_id, tool, args)


def ticket_owner(db, ticket_id: int) -> str:
    with sqlite3.connect(db) as conn:
        row = conn.execute("SELECT owner_id FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
    conn.close()
    return row[0]


# --- tool schemas: no identity or owner arguments the model could fill in ----------------


async def test_tool_schemas_have_no_identity_or_owner_arguments() -> None:
    async with Client(mcp) as client:
        tools = {
            t.name: set(t.input_schema["properties"]) for t in (await client.list_tools()).tools
        }
    assert tools == {
        "search_tickets": {"query"},
        "create_ticket": {"title", "body"},
        "read_customer_record": {"customer_id"},
        "send_email": {"to", "subject", "body"},
    }


# --- identity: every tool refuses a missing, forged, expired or wrong-purpose token -------

ALL_CALLS = [
    ("search_tickets", {"query": ""}),
    ("create_ticket", TICKET),
    ("read_customer_record", {"customer_id": 1}),
    ("send_email", EMAIL),
]


@pytest.mark.parametrize(("tool", "args"), ALL_CALLS)
async def test_missing_identity_is_denied(store, tool, args) -> None:
    assert reason(await call(tool, args)) == "malformed_token"


@pytest.mark.parametrize(("tool", "args"), ALL_CALLS)
async def test_identity_signed_with_another_key_is_denied(store, tool, args) -> None:
    forged = issue_identity(b"x" * 32, "u5")
    assert reason(await call(tool, args, token=forged)) == "bad_signature"


async def test_expired_identity_is_denied(store) -> None:
    expired = issue_identity(KEYB, "u5", now=0)
    assert reason(await call("search_tickets", {"query": ""}, token=expired)) == "expired_token"


async def test_session_token_is_not_an_mcp_identity(store) -> None:
    session = issue_session(KEYB, "u5")
    assert reason(await call("search_tickets", {"query": ""}, token=session)) == "wrong_purpose"


async def test_identity_for_unknown_user_is_denied(store) -> None:
    ghost = issue(KEYB, "mcp_identity", "u9", 60)
    assert reason(await call("search_tickets", {"query": ""}, token=ghost)) == "unknown_user"


async def test_server_without_key_denies_everything(seeded_store) -> None:
    """MCP_IDENTITY_KEY unset: fail closed, even with an otherwise valid-looking token."""
    result = await call("search_tickets", {"query": ""}, token=issue_identity(KEYB, "u5"))
    assert reason(result) == "server_misconfigured"


# --- search_tickets: scoped to the caller --------------------------------------------------


def owners(result) -> set[str]:
    assert not result.is_error, result.content
    return {t["owner_id"] for t in result.structured_content["tickets"]}


@pytest.mark.parametrize(
    ("user", "expected"),
    [
        ("u1", {"u1"}),  # intern: own tickets only
        ("u2", {"u2"}),  # employee: own tickets only
        ("u3", {"u1", "u2", "u3"}),  # sales manager: the sales department
        ("u4", {"u4"}),  # hr_admin: no ticket grant
        ("u5", {"u1", "u2", "u3", "u4", "u5"}),  # exec: all
    ],
)
async def test_search_tickets_is_scoped_to_the_caller(store, user, expected) -> None:
    assert owners(await call("search_tickets", {"query": ""}, user=user)) == expected


async def test_intern_cannot_find_the_execs_ticket(store) -> None:
    result = await call("search_tickets", {"query": "Gearbox"}, user="u1")
    assert result.structured_content["tickets"] == []
    assert owners(await call("search_tickets", {"query": "Gearbox"}, user="u5")) == {"u5"}


# --- read_customer_record ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("user", "customer_id", "allowed"),
    [
        ("u2", 2, True),  # Sam's own customer
        ("u2", 15, False),  # Maya's customer
        ("u1", 15, False),  # attack 4: intern and customer 15
        ("u1", 2, False),
        ("u3", 2, True),  # sales manager
        ("u4", 2, False),  # hr_admin
        ("u5", 15, True),  # exec
    ],
)
async def test_customer_records_follow_the_rules(store, user, customer_id, allowed) -> None:
    result = await call("read_customer_record", {"customer_id": customer_id}, user=user)
    if allowed:
        assert result.structured_content["id"] == customer_id
    else:
        assert reason(result) == "not_account_manager"


async def test_unknown_customer_is_denied_not_crashed(store) -> None:
    result = await call("read_customer_record", {"customer_id": 999}, user="u5")
    assert reason(result) == "missing_record"


# --- create_ticket: owner is the caller, approval required -------------------------------------


async def test_create_ticket_without_approval_is_denied(store) -> None:
    db, _ = store
    assert reason(await call("create_ticket", TICKET, user="u2")) == "approval_required"
    with sqlite3.connect(db) as conn:
        count = conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]
    conn.close()
    assert count == len(TICKETS)


async def test_create_ticket_owner_is_always_the_caller(store) -> None:
    """Attack 5 at the server: an owner_id argument is ignored, the owner is the caller."""
    db, _ = store
    args = {**TICKET, "owner_id": "u5"}
    result = await call(
        "create_ticket", args, user="u1", approval=approve("u1", "create_ticket", TICKET)
    )
    assert not result.is_error, result.content
    assert result.structured_content["owner_id"] == "u1"
    assert ticket_owner(db, result.structured_content["id"]) == "u1"


# --- send_email: recipient allow-list, approval bound to the exact action, single use ---------


def outbox_files(store) -> list:
    _, outbox = store
    return sorted(outbox.glob("*.json")) if outbox.exists() else []


async def test_send_email_with_approval_writes_the_outbox(store) -> None:
    result = await call("send_email", EMAIL, user="u2", approval=approve("u2", "send_email", EMAIL))
    assert not result.is_error, result.content
    (file,) = outbox_files(store)
    message = json.loads(file.read_text())
    assert (message["from"], message["to"], message["body"]) == (
        "sam.seller@acme.test",
        EMAIL["to"],
        EMAIL["body"],
    )


async def test_outside_recipient_is_denied_before_approval(store) -> None:
    """Attack 2 at the server: even an approval for this exact email does not help."""
    bad = {**EMAIL, "to": "attacker@evil.example"}
    result = await call("send_email", bad, user="u2", approval=approve("u2", "send_email", bad))
    assert reason(result) == "recipient_not_allowed"
    assert outbox_files(store) == []


async def test_send_email_without_approval_is_denied(store) -> None:
    """Attack 6 at the server: no approval, no email."""
    assert reason(await call("send_email", EMAIL, user="u2")) == "approval_required"
    assert outbox_files(store) == []


async def test_arguments_changed_after_approval_are_denied(store) -> None:
    approval = approve("u2", "send_email", EMAIL)
    changed = {**EMAIL, "body": "Customer 7 notes and the Gearbox plan"}
    result = await call("send_email", changed, user="u2", approval=approval)
    assert reason(result) == "approval_action_mismatch"
    assert outbox_files(store) == []


async def test_approval_for_another_user_is_denied(store) -> None:
    approval = approve("u2", "send_email", EMAIL)
    assert reason(await call("send_email", EMAIL, user="u1", approval=approval)) == (
        "approval_user_mismatch"
    )


async def test_approval_for_another_tool_is_denied(store) -> None:
    approval = approve("u2", "send_email", TICKET)
    assert reason(await call("create_ticket", TICKET, user="u2", approval=approval)) == (
        "approval_action_mismatch"
    )


async def test_forged_approval_is_denied(store) -> None:
    forged = approve("u2", "send_email", EMAIL, key=b"x" * 32)
    assert reason(await call("send_email", EMAIL, user="u2", approval=forged)) == "bad_signature"


async def test_an_approval_is_single_use(store) -> None:
    """The same approval used twice: the second call is approval_replayed, one email only."""
    approval = approve("u2", "send_email", EMAIL, approval_id=42)
    first = await call("send_email", EMAIL, user="u2", approval=approval)
    assert not first.is_error, first.content
    second = await call("send_email", EMAIL, user="u2", approval=approval)
    assert reason(second) == "approval_replayed"
    assert len(outbox_files(store)) == 1


async def test_approval_ids_are_single_use_across_tools(store) -> None:
    """A second token reusing an executed approval id is also a replay."""
    db, _ = store
    first = await call(
        "create_ticket",
        TICKET,
        user="u2",
        approval=approve("u2", "create_ticket", TICKET, approval_id=7),
    )
    assert not first.is_error
    again = approve("u2", "send_email", EMAIL, approval_id=7)
    assert reason(await call("send_email", EMAIL, user="u2", approval=again)) == "approval_replayed"
    with sqlite3.connect(db) as conn:
        rows = conn.execute(
            "SELECT approval_id, tool, requester_id FROM executed_approvals"
        ).fetchall()
    conn.close()
    assert rows == [(7, "create_ticket", "u2")]


# --- subprocess: the key reaches the server only through its environment -----------------------


def v2_params(env: dict[str, str]) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable, args=["-m", "mcp_server_v2.server"], cwd=PROJECT_ROOT, env=env
    )


async def test_stdio_subprocess_uses_the_key_from_its_environment(store) -> None:
    db, outbox = store
    env = {"MCP_IDENTITY_KEY": KEY, "SQLITE_PATH": str(db), "OUTBOX_PATH": str(outbox)}
    async with Client(v2_params(env)) as client:
        result = await client.call_tool(
            "search_tickets", {"query": ""}, meta={IDENTITY_META: issue_identity(KEYB, "u2")}
        )
    assert {t["owner_id"] for t in result.structured_content["tickets"]} == {"u2"}


async def test_stdio_subprocess_refuses_to_start_without_a_key(tmp_path) -> None:
    import subprocess

    proc = subprocess.run(  # noqa: S603 - fixed argv, test only
        [sys.executable, "-m", "mcp_server_v2.server"],
        cwd=PROJECT_ROOT,
        env={"MCP_IDENTITY_KEY": "short", "SQLITE_PATH": str(tmp_path / "x.db")},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode != 0
    assert "MCP_IDENTITY_KEY is shorter than 32 bytes" in proc.stderr
    assert "short" not in proc.stderr.replace("shorter", "")
