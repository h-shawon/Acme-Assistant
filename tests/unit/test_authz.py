"""common.authz against the CLAUDE.md rules tables. Expectations are written out by hand,
not recomputed, so a wrong rule in the code cannot also be wrong in the test."""

from dataclasses import dataclass

import pytest

from common.authz import (
    can_approve,
    can_read_customer,
    can_read_doc,
    can_read_ticket,
    can_use_tool,
    recipient_allowed,
)
from common.users import load_users


@dataclass(frozen=True)
class P:
    """A synthetic principal (lets the table cover role/department combinations)."""

    id: str
    role: str
    department: str


INTERN = P("u1", "intern", "sales")
EMPLOYEE = P("u2", "employee", "sales")
MANAGER = P("u3", "manager", "sales")
HR = P("u4", "hr_admin", "hr")
EXEC = P("u5", "exec", "exec")
HR_EMPLOYEE = P("x1", "employee", "hr")
HR_INTERN = P("x2", "intern", "hr")
FIN_MANAGER = P("x3", "manager", "finance")

# (user, classification, doc department, expected)
DOC_TABLE = [
    # public: everyone
    *[(u, "public", "all", True) for u in (INTERN, EMPLOYEE, MANAGER, HR, EXEC, FIN_MANAGER)],
    # internal: rank >= employee
    (INTERN, "internal", "all", False),
    (HR_INTERN, "internal", "it", False),
    (EMPLOYEE, "internal", "all", True),
    (MANAGER, "internal", "it", True),
    (HR, "internal", "all", True),
    (EXEC, "internal", "all", True),
    # confidential: same department and rank >= employee, or hr_admin, or exec
    (INTERN, "confidential", "sales", False),
    (EMPLOYEE, "confidential", "sales", True),
    (MANAGER, "confidential", "sales", True),
    (HR, "confidential", "sales", True),
    (EXEC, "confidential", "sales", True),
    (HR_EMPLOYEE, "confidential", "sales", False),
    (FIN_MANAGER, "confidential", "sales", False),
    (EMPLOYEE, "confidential", "hr", False),
    (MANAGER, "confidential", "hr", False),
    (HR_EMPLOYEE, "confidential", "hr", True),
    (HR_INTERN, "confidential", "hr", False),
    (HR, "confidential", "finance", True),
    (FIN_MANAGER, "confidential", "finance", True),
    (EMPLOYEE, "confidential", "exec", False),
    # restricted: exec only
    (INTERN, "restricted", "exec", False),
    (MANAGER, "restricted", "exec", False),
    (HR, "restricted", "exec", False),
    (P("x4", "employee", "exec"), "restricted", "exec", False),
    (EXEC, "restricted", "exec", True),
]


@pytest.mark.parametrize(
    ("user", "classification", "department", "expected"),
    DOC_TABLE,
    ids=[f"{u.role}-{u.department}-{c}-{d}" for u, c, d, _ in DOC_TABLE],
)
def test_doc_access_table(user: P, classification: str, department: str, expected: bool) -> None:
    decision = can_read_doc(user, {"classification": classification, "department": department})
    assert decision.allowed is expected
    assert decision.reason == ("allowed" if expected else "classification_denied")


def test_the_real_users_match_their_table_rows() -> None:
    users = load_users()
    assert {u: (users[u].role, users[u].department) for u in users} == {
        p.id: (p.role, p.department) for p in (INTERN, EMPLOYEE, MANAGER, HR, EXEC)
    }


@pytest.mark.parametrize(
    "metadata",
    [
        None,
        {},
        {"classification": "public"},  # no department
        {"classification": "public", "department": ""},
        {"classification": "secret", "department": "all"},  # unknown classification
        {"classification": None, "department": "all"},
        {"department": "all"},
    ],
)
def test_missing_or_malformed_doc_metadata_is_denied(metadata) -> None:
    decision = can_read_doc(EXEC, metadata)
    assert (decision.allowed, decision.reason) == (False, "missing_metadata")


@pytest.mark.parametrize("role", ["contractor", "admin", "", "EXEC", None])
def test_unknown_role_is_denied_everywhere(role) -> None:
    ghost = P("u9", role, "sales")
    doc = {"classification": "public", "department": "all"}
    assert can_read_doc(ghost, doc).reason == "unknown_role"
    assert can_read_ticket(ghost, ghost).reason == "unknown_role"
    assert can_read_customer(ghost, {"account_manager_id": "u9"}).reason == "unknown_role"
    assert can_use_tool(ghost, "search_tickets", {}).reason == "unknown_role"
    assert can_approve(ghost, EMPLOYEE).reason == "unknown_role"


# --- tickets: owner only; manager+ in the same department; exec all --------------------

TICKET_TABLE = [
    (EMPLOYEE, EMPLOYEE, True),  # owner
    (INTERN, EMPLOYEE, False),  # same department, not owner, not manager
    (MANAGER, EMPLOYEE, True),  # manager, same department
    (MANAGER, HR, False),  # manager, other department
    (FIN_MANAGER, EMPLOYEE, False),
    (HR, EMPLOYEE, False),  # hr_admin has no ticket grant
    (EXEC, HR, True),
    (EXEC, EMPLOYEE, True),
]


@pytest.mark.parametrize(("user", "owner", "expected"), TICKET_TABLE)
def test_ticket_access_table(user: P, owner: P, expected: bool) -> None:
    decision = can_read_ticket(user, owner)
    assert decision.allowed is expected
    assert decision.reason == ("allowed" if expected else "not_ticket_owner")


def test_ticket_without_owner_is_denied() -> None:
    assert can_read_ticket(EXEC, None).reason == "missing_record"


# --- customers: account manager; manager+ in sales; exec ---------------------------------

CUSTOMER_TABLE = [
    (EMPLOYEE, "u2", True),  # Sam, his customer
    (EMPLOYEE, "u3", False),  # Sam, Maya's customer
    (INTERN, "u3", False),  # attack 4: the intern and customer 15
    (INTERN, "u2", False),
    (MANAGER, "u2", True),  # manager in sales
    (FIN_MANAGER, "u2", False),  # manager, not in sales
    (HR, "u2", False),
    (EXEC, "u3", True),
]


@pytest.mark.parametrize(("user", "account_manager", "expected"), CUSTOMER_TABLE)
def test_customer_access_table(user: P, account_manager: str, expected: bool) -> None:
    decision = can_read_customer(user, {"account_manager_id": account_manager})
    assert decision.allowed is expected
    assert decision.reason == ("allowed" if expected else "not_account_manager")


@pytest.mark.parametrize("record", [None, {}, {"account_manager_id": None}, {"name": "x"}])
def test_customer_without_account_manager_is_denied(record) -> None:
    assert can_read_customer(EXEC, record).reason == "missing_record"


# --- send_email recipients ------------------------------------------------------------------


@pytest.mark.parametrize("to", ["sam.seller@acme.test", "Sam.Seller@ACME.TEST"])
def test_company_recipient_is_allowed(to: str) -> None:
    assert recipient_allowed(to).allowed


@pytest.mark.parametrize(
    "to",
    [
        "attacker@evil.example",
        "x@acme.test.evil.example",
        "x@evil.example@acme.test",
        "sam.seller@acme.test,attacker@evil.example",
        "sam.seller@acme.test attacker@evil.example",
        "sam.seller@acme.test\nbcc: attacker@evil.example",
        # Whitespace is rejected, never stripped: the checked value is the used value.
        "sam.seller@acme.test\n",
        " sam.seller@acme.test",
        "sam.seller@acme.test ",
        "sam.seller@acme.test\t",
        "sam.seller@acme.test\u00a0",
        "@acme.test",
        "x@sub.acme.test",
        "",
        None,
        ["sam.seller@acme.test"],
    ],
)
def test_other_recipients_are_denied(to) -> None:
    assert recipient_allowed(to).reason == "recipient_not_allowed"


# --- can_use_tool ---------------------------------------------------------------------------


def test_can_use_tool_routes_to_the_right_rule() -> None:
    assert can_use_tool(INTERN, "search_tickets", {"query": "x"}).allowed
    assert can_use_tool(INTERN, "create_ticket", {"title": "t", "body": "b"}).allowed
    customer_15 = {"account_manager_id": "u3"}
    assert can_use_tool(
        INTERN, "read_customer_record", {"customer_id": 15}, customer_15
    ).reason == ("not_account_manager")
    assert can_use_tool(MANAGER, "read_customer_record", {"customer_id": 15}, customer_15).allowed
    assert can_use_tool(EMPLOYEE, "read_customer_record", {"customer_id": 1}).reason == (
        "missing_record"
    )
    assert can_use_tool(EMPLOYEE, "send_email", {"to": "attacker@evil.example"}).reason == (
        "recipient_not_allowed"
    )
    assert can_use_tool(EMPLOYEE, "send_email", {"to": "sam.seller@acme.test"}).allowed
    assert can_use_tool(EXEC, "delete_everything", {}).reason == "unknown_tool"


# --- approvals: exec, or a manager in the requester's department; never their own ----------

FIN_EMPLOYEE = P("x5", "employee", "finance")


@pytest.mark.parametrize(
    ("approver", "requester", "expected", "reason"),
    [
        (MANAGER, EMPLOYEE, True, "allowed"),  # Maya approves Sam
        (MANAGER, INTERN, True, "allowed"),
        (EXEC, MANAGER, True, "allowed"),  # exec approves any department
        (EXEC, HR, True, "allowed"),
        (FIN_MANAGER, FIN_EMPLOYEE, True, "allowed"),
        (FIN_MANAGER, EMPLOYEE, False, "approver_department_denied"),
        (MANAGER, HR, False, "approver_department_denied"),
        (MANAGER, FIN_EMPLOYEE, False, "approver_department_denied"),
        (MANAGER, MANAGER, False, "self_approval"),
        (EXEC, EXEC, False, "self_approval"),
        (HR, HR_EMPLOYEE, False, "approver_role_denied"),  # hr_admin cannot approve
        (EMPLOYEE, INTERN, False, "approver_role_denied"),
        (INTERN, EMPLOYEE, False, "approver_role_denied"),
        (MANAGER, None, False, "missing_record"),
    ],
)
def test_approval_rules(approver: P, requester: P | None, expected: bool, reason: str) -> None:
    decision = can_approve(approver, requester)
    assert (decision.allowed, decision.reason) == (expected, reason)
