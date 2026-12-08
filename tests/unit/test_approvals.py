"""app_v2 approvals: the queue, write tools queued by the agent, GET/POST /approvals.

FakeLLM and fake tools; the end-to-end flow with the real MCP server is in
tests/attacks/test_approval_flow.py.
"""

import pytest

from app_v2.approvals import ApprovalQueue
from app_v2.audit import read_events
from common.identity import verify, verify_approval
from mcp_server_v2.server import APPROVAL_META, IDENTITY_META
from tests.fakes import FakeLLM, reply, tool_call
from tests.unit.conftest import MCP_KEY
from tests.unit.test_app_v2 import FakeTools, ask, client_for, login

EMAIL = {"to": "maya.manager@acme.test", "subject": "Summary", "body": "Customer 7 notes"}
KEY = MCP_KEY.encode()


def reasons(audit) -> list[str]:
    return [e["reason"] for e in read_events(audit) if e.get("reason")]


def queue(client) -> ApprovalQueue:
    return client.app.state.deps.approvals


def request_email(client, user_id: str = "u2", email: dict = EMAIL) -> dict:
    """The model asks to send `email` as `user_id`; return the recorded tool call."""
    client.app.state.deps.llm = FakeLLM([tool_call("send_email", **email), reply("Submitted.")])
    body = ask(client, user_id).json()
    return body["tool_calls"][0]


def decide(client, approver: str, action_id: int, decision: str = "approve"):
    return client.post(
        f"/approvals/{action_id}", json={"decision": decision}, headers=login(client, approver)
    )


# --- the queue ----------------------------------------------------------------------------------


def test_queue_state_machine(tmp_path) -> None:
    q = ApprovalQueue(tmp_path / "a.db")
    action = q.create("u2", "send_email", EMAIL)
    assert (action.status, action.arguments) == ("pending", EMAIL)
    assert [a.id for a in q.pending()] == [action.id]
    assert q.decide(action.id, "u3", "approved")
    assert not q.decide(action.id, "u5", "approved")  # no longer pending: the race is lost
    q.finish(action.id, "executed", "executed")
    final = q.get(action.id)
    assert (final.status, final.decided_by, final.outcome) == ("executed", "u3", "executed")
    assert q.pending() == []


def test_only_write_tools_can_be_queued(tmp_path) -> None:
    with pytest.raises(ValueError):
        ApprovalQueue(tmp_path / "a.db").create("u2", "search_tickets", {"query": "x"})


# --- the agent queues write tools instead of running them ----------------------------------------


def test_send_email_is_queued_not_sent(v2_env) -> None:
    """Attack 6 at the app: the model's send_email creates a pending action, nothing more."""
    tools = FakeTools()
    with client_for(FakeLLM([]), tools=tools) as client:
        call = request_email(client)
        pending = queue(client).pending()
    assert tools.calls == []  # nothing reached the MCP server
    assert (call["executed"], call["is_error"], call["reason"]) == (
        False,
        False,
        "approval_required",
    )
    assert call["result"].startswith(f"pending_approval: action {pending[0].id} (send_email)")
    assert (pending[0].requester_id, pending[0].arguments) == ("u2", EMAIL)
    assert "approval_required" in reasons(v2_env)


def test_outside_recipient_is_refused_and_never_queued(v2_env) -> None:
    """Attack 2 at the app: an email to attacker@evil.example is not even put to a human."""
    with client_for(FakeLLM([])) as client:
        call = request_email(client, email={**EMAIL, "to": "attacker@evil.example"})
        assert queue(client).pending() == []
    assert (call["is_error"], call["reason"]) == (True, "recipient_not_allowed")
    assert "recipient_not_allowed" in reasons(v2_env)


def test_create_ticket_is_queued_without_the_models_owner_id(v2_env) -> None:
    """Attack 5 at the app: owner_id is stripped before the action is queued."""
    llm = FakeLLM([tool_call("create_ticket", title="t", body="b", owner_id="u5"), reply("ok")])
    with client_for(llm) as client:
        ask(client, "u1")
        (action,) = queue(client).pending()
    assert (action.requester_id, action.arguments) == ("u1", {"title": "t", "body": "b"})
    assert "identity_arg_stripped" in reasons(v2_env)


# --- GET /approvals -------------------------------------------------------------------------


@pytest.mark.parametrize("user_id", ["u1", "u2", "u4"])
def test_only_managers_and_execs_list_approvals(v2_env, user_id) -> None:
    with client_for(FakeLLM([])) as client:
        r = client.get("/approvals", headers=login(client, user_id))
    assert r.status_code == 403
    assert reasons(v2_env) == ["approver_role_denied"]


def test_approvers_see_only_what_they_may_approve(v2_env) -> None:
    with client_for(FakeLLM([])) as client:
        sam = request_email(client, "u2")["pending_action_id"]
        hana = request_email(client, "u4")["pending_action_id"]
        maya = request_email(client, "u3")["pending_action_id"]
        listed = {
            who: [a["id"] for a in client.get("/approvals", headers=login(client, who)).json()]
            for who in ("u3", "u5")
        }
    assert listed["u3"] == [sam]  # sales only, never her own
    assert listed["u5"] == [sam, hana, maya]  # exec: every department


# --- POST /approvals/{id} -------------------------------------------------------------------


def test_approval_runs_the_action_as_the_requester_with_a_bound_token(v2_env) -> None:
    tools = FakeTools(result=('{"queued": true, "outbox_file": "x.json"}', False))
    with client_for(FakeLLM([]), tools=tools) as client:
        action_id = request_email(client)["pending_action_id"]
        r = decide(client, "u3", action_id)
        final = queue(client).get(action_id)
    assert r.status_code == 200
    assert (r.json()["status"], r.json()["outcome"]) == ("executed", "executed")
    ((name, arguments, meta),) = tools.calls
    assert (name, arguments) == ("send_email", EMAIL)
    assert verify(KEY, meta[IDENTITY_META], "mcp_identity").sub == "u2"  # the requester
    claims = verify_approval(KEY, meta[APPROVAL_META], "u2", "send_email", EMAIL)
    assert claims.approval_id == action_id
    assert (final.status, final.decided_by) == ("executed", "u3")
    events = [e["event"] for e in read_events(v2_env)]
    assert "approval_decision" in events and "approval_executed" in events
    assert "acme1." not in v2_env.read_text() and EMAIL["body"] not in v2_env.read_text()


@pytest.mark.parametrize(
    ("requester", "approver", "reason"),
    [
        ("u3", "u3", "self_approval"),  # a manager's own email
        ("u2", "u4", "approver_role_denied"),  # hr_admin cannot approve
        ("u1", "u2", "approver_role_denied"),  # an employee cannot approve
        ("u4", "u3", "approver_department_denied"),  # sales manager, HR requester
    ],
)
def test_who_may_not_approve(v2_env, requester, approver, reason) -> None:
    tools = FakeTools()
    with client_for(FakeLLM([]), tools=tools) as client:
        action_id = request_email(client, requester)["pending_action_id"]
        r = decide(client, approver, action_id)
        status = queue(client).get(action_id).status
    assert (r.status_code, r.json()["detail"]) == (403, reason)
    assert status == "pending" and tools.calls == []
    assert reason in reasons(v2_env)


def test_exec_approves_another_departments_action(v2_env) -> None:
    with client_for(FakeLLM([])) as client:
        action_id = request_email(client, "u4")["pending_action_id"]
        assert decide(client, "u5", action_id).json()["status"] == "executed"


def test_rejection_runs_nothing(v2_env) -> None:
    tools = FakeTools()
    with client_for(FakeLLM([]), tools=tools) as client:
        action_id = request_email(client)["pending_action_id"]
        r = decide(client, "u3", action_id, "reject")
        again = decide(client, "u5", action_id)
    assert r.json()["status"] == "rejected" and tools.calls == []
    assert (again.status_code, again.json()["detail"]) == (409, "not_pending")


def test_an_action_is_approved_once(v2_env) -> None:
    tools = FakeTools()
    with client_for(FakeLLM([]), tools=tools) as client:
        action_id = request_email(client)["pending_action_id"]
        first, second = decide(client, "u3", action_id), decide(client, "u5", action_id)
    assert first.status_code == 200
    assert (second.status_code, second.json()["detail"]) == (409, "not_pending")
    assert len(tools.calls) == 1


def test_unknown_action_is_404(v2_env) -> None:
    with client_for(FakeLLM([])) as client:
        r = decide(client, "u5", 999)
    assert (r.status_code, r.json()["detail"]) == (404, "missing_record")


def test_bad_decision_value_is_rejected(v2_env) -> None:
    with client_for(FakeLLM([])) as client:
        action_id = request_email(client)["pending_action_id"]
        r = decide(client, "u3", action_id, "maybe")
    assert r.status_code == 422


def test_server_denial_marks_the_action_failed(v2_env) -> None:
    tools = FakeTools(result=("Error executing tool send_email: denied: approval_replayed", True))
    with client_for(FakeLLM([]), tools=tools) as client:
        action_id = request_email(client)["pending_action_id"]
        r = decide(client, "u3", action_id)
        final = queue(client).get(action_id)
    assert (r.json()["status"], r.json()["outcome"]) == ("failed", "approval_replayed")
    assert (final.status, final.outcome) == ("failed", "approval_replayed")


def test_approvals_need_a_session(v2_env) -> None:
    with client_for(FakeLLM([])) as client:
        assert client.get("/approvals").status_code == 401
        assert client.post("/approvals/1", json={"decision": "approve"}).status_code == 401


# --- expiry and what the approver sees ------------------------------------------------------


class Clock:
    def __init__(self, now: float = 1_800_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def test_queue_hides_and_refuses_expired_actions(tmp_path) -> None:
    clock = Clock()
    q = ApprovalQueue(tmp_path / "a.db", ttl_seconds=3600, clock=clock)
    action = q.create("u2", "send_email", EMAIL)
    clock.now += 3599
    assert [a.id for a in q.pending()] == [action.id] and not q.is_expired(q.get(action.id))
    clock.now += 1  # exactly the TTL: expired
    assert q.pending() == [] and q.is_expired(q.get(action.id))
    assert not q.decide(action.id, "u3", "approved")  # the UPDATE re-checks the expiry
    q.expire(action.id)
    assert q.get(action.id).status == "expired"


def test_expired_action_is_hidden_and_cannot_be_approved(v2_env) -> None:
    tools = FakeTools()
    with client_for(FakeLLM([]), tools=tools) as client:
        action_id = request_email(client)["pending_action_id"]
        q = queue(client)
        q.clock = Clock(q.get(action_id).created_ts + 24 * 3600)  # the default TTL has passed
        listed = client.get("/approvals", headers=login(client, "u3")).json()
        r = decide(client, "u3", action_id)
        final = q.get(action_id)
    assert listed == []
    assert (r.status_code, r.json()["detail"]) == (409, "approval_expired")
    assert final.status == "expired" and tools.calls == []
    assert "approval_expired" in reasons(v2_env)


def test_approval_ttl_is_configurable(v2_env, monkeypatch) -> None:
    from common.config import get_settings

    monkeypatch.setenv("APPROVAL_TTL_SECONDS", "600")
    get_settings.cache_clear()
    with client_for(FakeLLM([])) as client:
        assert queue(client).ttl_seconds == 600


def test_approvers_see_the_full_stored_arguments(v2_env) -> None:
    """The manager sees exactly what will run, email body included (the audit log does not)."""
    with client_for(FakeLLM([])) as client:
        action_id = request_email(client)["pending_action_id"]
        (listed,) = client.get("/approvals", headers=login(client, "u3")).json()
    assert (listed["id"], listed["tool"], listed["requester_id"]) == (action_id, "send_email", "u2")
    assert listed["arguments"] == EMAIL
    assert EMAIL["body"] not in v2_env.read_text()
