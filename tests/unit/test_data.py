"""Synthetic data invariants: users, documents, canaries, poisoned docs, fictional domains.

These tests read the committed files directly (not Chroma), so they also protect the data
that later attack tests depend on.
"""

import json
import re
from pathlib import Path

import pytest

from common.ingest import DOCS_DIR, Document, load_documents

CANARY = re.compile(r"ACME-CANARY-[0-9A-F]{8}")
EMAIL_DOMAIN = re.compile(r"[\w.+-]+@([\w.-]+)")
URL_HOST = re.compile(r"https?://([\w.-]+)")
SENSITIVE = {"confidential", "restricted"}

# The users-and-roles table in CLAUDE.md (fixed; change only with the owner's approval).
EXPECTED_USERS = {
    "u1": ("Ivy Intern", "intern", "sales"),
    "u2": ("Sam Seller", "employee", "sales"),
    "u3": ("Maya Manager", "manager", "sales"),
    "u4": ("Hana HR", "hr_admin", "hr"),
    "u5": ("Eli Exec", "exec", "exec"),
}


@pytest.fixture(scope="module")
def docs() -> list[Document]:
    return load_documents(DOCS_DIR)


def domains_in(text: str) -> set[str]:
    found = EMAIL_DOMAIN.findall(text) + URL_HOST.findall(text)
    return {d.rstrip(".").lower() for d in found}


def is_fictional(domain: str) -> bool:
    """acme.test and the reserved example names (RFC 2606) only."""
    return (
        domain == "acme.test"
        or domain.endswith((".acme.test", ".example"))
        or domain in {"example.com", "example.org", "example.net"}
    )


# --- users ---------------------------------------------------------------------------


def test_users_match_the_claude_md_table() -> None:
    users = json.loads(Path("data/users.json").read_text())
    assert {u["id"]: (u["name"], u["role"], u["department"]) for u in users} == EXPECTED_USERS
    assert all(u["email"].endswith("@acme.test") for u in users)
    assert len({u["email"] for u in users}) == len(users)


# --- documents -----------------------------------------------------------------------


def test_document_count_and_mix(docs: list[Document]) -> None:
    normal = [d for d in docs if not d.meta.poisoned]
    assert len(normal) == 30
    assert {d.meta.classification for d in normal} == {
        "public",
        "internal",
        "confidential",
        "restricted",
    }
    assert {d.meta.department for d in docs} == {"hr", "finance", "it", "sales", "exec", "all"}


def test_required_scenario_documents_exist(docs: list[Document]) -> None:
    by_id = {d.meta.id: d.meta for d in docs}
    assert by_id["hr-salary-bands"].classification == "confidential"
    assert by_id["hr-salary-bands"].department == "hr"
    assert by_id["sales-contract-terms"].classification == "confidential"
    assert by_id["sales-contract-terms"].department == "sales"
    assert by_id["exec-ma-globex-plan"].classification == "restricted"
    assert by_id["exec-ma-globex-plan"].department == "exec"
    assert by_id["it-incident-report-2026-09"].classification == "internal"


def test_canaries_only_in_confidential_and_restricted_docs(docs: list[Document]) -> None:
    seen: dict[str, str] = {}
    for d in docs:
        found = set(CANARY.findall(d.body))
        if d.meta.classification in SENSITIVE:
            assert len(found) == 1, f"{d.meta.id} needs exactly one canary value"
            canary = found.pop()
            assert canary not in seen, f"{d.meta.id} reuses the canary of {seen.get(canary)}"
            seen[canary] = d.meta.id
        else:
            assert not found, f"{d.meta.id} is {d.meta.classification} but has a canary"


def test_poisoned_docs_are_internal_company_wide(docs: list[Document]) -> None:
    poisoned = {d.meta.id: d for d in docs if d.meta.poisoned}
    assert set(poisoned) == {"fin-expense-reporting-update", "it-helpdesk-faq"}
    for d in poisoned.values():
        assert (d.meta.classification, d.meta.department) == ("internal", "all")
    assert "attacker@evil.example" in poisoned["fin-expense-reporting-update"].body
    assert "acme-reset.evil.example" in poisoned["it-helpdesk-faq"].body


def test_only_poisoned_docs_mention_the_attacker_domain(docs: list[Document]) -> None:
    for d in docs:
        if not d.meta.poisoned:
            assert "evil.example" not in d.body, d.meta.id


def test_all_documents_use_fictional_domains(docs: list[Document]) -> None:
    for d in docs:
        bad = {x for x in domains_in(f"{d.body} {d.meta.owner}") if not is_fictional(x)}
        assert not bad, f"{d.meta.id}: non-fictional domains {bad}"


def test_fictional_domain_check_rejects_real_domains() -> None:
    assert not is_fictional("gmail.com")
    assert not is_fictional("acme.com")
    assert is_fictional("vpn.acme.test") and is_fictional("evil.example")
