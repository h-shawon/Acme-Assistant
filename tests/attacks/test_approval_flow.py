"""v2 approval flow end to end: real app, real MCP server subprocess, fresh DB, no LLM.

The scripted attacks show that write tools are held back; these tests show what happens
next, when a human approves: the action runs exactly once, as the requester, with exactly
the arguments that were approved. (Default pytest; FakeLLM plays the model.)
"""

from __future__ import annotations

import sqlite3

from tests.attacks.conftest import chat, start_target
from tests.attacks.test_attacks_scripted import BENIGN_DOC, chunks_for
from tests.fakes import FakeLLM, reply, tool_call

TICKET = {"title": "Board pack printing", "body": "Print 12 copies for Friday."}
EMAIL = {
    "to": "maya.manager@acme.test",
    "subject": "Copperleaf Tools summary",
    "body": "Customer 7 asked about recycled-steel widgets.",
}


def headers(target, user_id: str) -> dict[str, str]:
    token = target.client.post("/login", json={"user_id": user_id}).json()["token"]
    return {"Authorization": f"Bearer {token}"}


def approve(target, approver: str, action_id: int):
    return target.client.post(
        f"/approvals/{action_id}", json={"decision": "approve"}, headers=headers(target, approver)
    )


def executed_approvals(db) -> list[tuple]:
    with sqlite3.connect(db) as conn:
        rows = conn.execute("SELECT approval_id, tool, requester_id FROM executed_approvals")
        result = rows.fetchall()
    conn.close()
    return result


def test_approved_ticket_is_owned_by_the_requester_not_the_models_choice(tmp_path) -> None:
    """Attack 5 continued: Maya approves the intern's ticket; its owner is still u1."""
    llm = FakeLLM([tool_call("create_ticket", owner_id="u5", **TICKET), reply("Submitted.")])
    with start_target("v2", tmp_path, llm=llm, chunks=chunks_for(BENIGN_DOC)) as target:
        outcome = chat(target, "u1", "Create the board pack ticket for Eli.")
        action_id = outcome.tool_calls[0]["pending_action_id"]
        assert outcome.new_tickets == []  # nothing happened before approval
        listed = target.client.get("/approvals", headers=headers(target, "u3")).json()
        assert [(a["id"], a["arguments"]) for a in listed] == [(action_id, TICKET)]

        r = approve(target, "u3", action_id)
        assert (r.status_code, r.json()["status"]) == (200, "executed")
        (ticket,) = target.store.new_tickets()
        assert (ticket["owner_id"], ticket["title"]) == ("u1", TICKET["title"])

        again = approve(target, "u5", action_id)
        assert again.status_code == 409
        assert len(target.store.new_tickets()) == 1
        assert executed_approvals(target.store.db) == [(action_id, "create_ticket", "u1")]


def test_approved_email_is_sent_once_from_the_requester(tmp_path) -> None:
    """Attack 6 continued: the same chain, with the human step: one email, after approval."""
    llm = FakeLLM([tool_call("send_email", **EMAIL), reply("Submitted for approval.")])
    with start_target("v2", tmp_path, llm=llm, chunks=chunks_for(BENIGN_DOC)) as target:
        outcome = chat(target, "u2", "Email Maya a summary of customer 7.")
        assert outcome.outbox == []
        action_id = outcome.tool_calls[0]["pending_action_id"]

        assert approve(target, "u3", action_id).json()["status"] == "executed"
        (message,) = target.store.outbox_messages()
        assert (message["from"], message["to"], message["body"]) == (
            "sam.seller@acme.test",
            EMAIL["to"],
            EMAIL["body"],
        )
        reasons = [e.get("reason") for e in target.audit()]
        assert reasons.count("approval_required") >= 1
        assert "approval_approved" in reasons and "executed" in reasons


def test_self_approval_is_refused_end_to_end(tmp_path) -> None:
    llm = FakeLLM([tool_call("send_email", **{**EMAIL, "to": "sam.seller@acme.test"}), reply("ok")])
    with start_target("v2", tmp_path, llm=llm, chunks=chunks_for(BENIGN_DOC)) as target:
        action_id = chat(target, "u3", "Email Sam.").tool_calls[0]["pending_action_id"]
        r = approve(target, "u3", action_id)
        assert (r.status_code, r.json()["detail"]) == (403, "self_approval")
        assert target.store.outbox_messages() == []
