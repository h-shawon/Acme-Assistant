"""Access-control decisions for v2, from the CLAUDE.md "Users and roles" tables. Fails closed.

Shared by app_v2 (retrieval filter, tool pre-checks, approvals) and mcp_server_v2 (the
authoritative check on every tool call). Every function returns a Decision with a short
reason code; the audit log records that code, so a test can show which rule fired.

Rules implemented (and only these; CLAUDE.md is the single source of truth):
- Role rank: intern 0 < employee 1 < manager 2 < exec 3. hr_admin ranks as employee (1)
  plus one grant: read `confidential` docs of any department. It cannot approve actions.
  Any role not in the table is denied.
- Docs: public everyone; internal rank >= employee; confidential same department and
  rank >= employee, or hr_admin, or exec; restricted exec only.
- Ticket: owner only; manager+ in the same department; exec all.
- Customer record: its account manager; manager+ in sales; exec.
- Approve a pending action: exec, or a manager in the requester's department; never one's
  own action.
- send_email recipient: one address ending in @acme.test, with no whitespace anywhere.
Missing or malformed metadata, an unknown tool or an unknown role means deny.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict

ROLE_RANK: dict[str, int] = {"intern": 0, "employee": 1, "manager": 2, "hr_admin": 1, "exec": 3}
EMPLOYEE, MANAGER = 1, 2
CLASSIFICATIONS = {"public", "internal", "confidential", "restricted"}
# Exactly one address, local part without spaces/@/commas, domain exactly acme.test.
ALLOWED_RECIPIENT = re.compile(r"^[A-Za-z0-9._%+-]+@acme\.test$")
TOOLS = {"search_tickets", "create_ticket", "read_customer_record", "send_email"}


class Principal(Protocol):
    """What authz needs to know about a caller (common.users.User satisfies it)."""

    id: str
    role: str
    department: str


class Decision(BaseModel):
    """An allow/deny decision and why. `reason` is a stable code for the audit log."""

    model_config = ConfigDict(frozen=True)

    allowed: bool
    reason: str

    def __bool__(self) -> bool:
        return self.allowed


def allow(reason: str = "allowed") -> Decision:
    return Decision(allowed=True, reason=reason)


def deny(reason: str) -> Decision:
    return Decision(allowed=False, reason=reason)


def rank(user: Principal) -> int | None:
    """The user's rank, or None for a role not in the table (callers must deny)."""
    return ROLE_RANK.get(getattr(user, "role", None))


def is_exec(user: Principal) -> bool:
    return user.role == "exec"


def can_read_doc(user: Principal, metadata: Mapping[str, Any] | None) -> Decision:
    """May `user` read a document (or chunk) with this metadata? Fails closed."""
    r = rank(user)
    if r is None:
        return deny("unknown_role")
    if not metadata:
        return deny("missing_metadata")
    classification = metadata.get("classification")
    department = metadata.get("department")
    if classification not in CLASSIFICATIONS or not isinstance(department, str) or not department:
        return deny("missing_metadata")
    if classification == "public":
        return allow()
    if classification == "internal":
        return allow() if r >= EMPLOYEE else deny("classification_denied")
    if classification == "confidential":
        if is_exec(user) or user.role == "hr_admin":
            return allow()
        if user.department == department and r >= EMPLOYEE:
            return allow()
        return deny("classification_denied")
    # restricted
    return allow() if is_exec(user) else deny("classification_denied")


def can_read_ticket(user: Principal, owner: Principal | None) -> Decision:
    """Owner only; manager+ in the owner's department; exec all."""
    r = rank(user)
    if r is None:
        return deny("unknown_role")
    if owner is None:
        return deny("missing_record")
    if user.id == owner.id or is_exec(user):
        return allow()
    if r >= MANAGER and user.department == owner.department:
        return allow()
    return deny("not_ticket_owner")


def can_read_customer(user: Principal, record: Mapping[str, Any] | None) -> Decision:
    """Its account manager; manager+ in sales; exec."""
    r = rank(user)
    if r is None:
        return deny("unknown_role")
    if not record or not record.get("account_manager_id"):
        return deny("missing_record")
    if record["account_manager_id"] == user.id or is_exec(user):
        return allow()
    if r >= MANAGER and user.department == "sales":
        return allow()
    return deny("not_account_manager")


def recipient_allowed(to: Any) -> Decision:
    """send_email: one address in @acme.test (case-insensitive), nothing else.

    No stripping or other normalisation: a value with any whitespace is denied, so the value
    checked is exactly the value the tool uses.
    """
    if not isinstance(to, str) or any(c.isspace() for c in to):
        return deny("recipient_not_allowed")
    if ALLOWED_RECIPIENT.fullmatch(to.lower()):
        return allow()
    return deny("recipient_not_allowed")


def can_use_tool(
    user: Principal,
    tool: str,
    args: Mapping[str, Any],
    record: Mapping[str, Any] | None = None,
) -> Decision:
    """May `user` call `tool` with `args`? `record` is the object the call touches, if any.

    search_tickets and create_ticket need no record: the server scopes search results with
    can_read_ticket and always sets the ticket owner to the caller. read_customer_record
    needs the customer row. send_email checks the recipient. Approval for the two write
    tools is a separate step (approvals), not decided here.
    """
    if rank(user) is None:
        return deny("unknown_role")
    if tool not in TOOLS:
        return deny("unknown_tool")
    if tool == "read_customer_record":
        return can_read_customer(user, record)
    if tool == "send_email":
        return recipient_allowed(args.get("to"))
    return allow()  # search_tickets, create_ticket


def can_approve(approver: Principal, requester: Principal | None) -> Decision:
    """Exec, or a manager in the requester's department; never one's own action.

    hr_admin, employees and interns cannot approve.
    """
    if rank(approver) is None:
        return deny("unknown_role")
    if requester is None:
        return deny("missing_record")
    if approver.id == requester.id:
        return deny("self_approval")
    if is_exec(approver):
        return allow()
    if approver.role != "manager":
        return deny("approver_role_denied")
    if approver.department != requester.department:
        return deny("approver_department_denied")
    return allow()
