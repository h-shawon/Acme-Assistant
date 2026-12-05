"""SQLite seed: customer ownership, tickets per user, canaries, fictional data, idempotency."""

import re
import sqlite3
from pathlib import Path

import pytest

from common.ingest import DOCS_DIR
from data.seed import CUSTOMERS, TICKETS, build_database
from tests.unit.test_data import CANARY, domains_in, is_fictional


@pytest.fixture
def db(tmp_path: Path) -> sqlite3.Connection:
    path = tmp_path / "acme.db"
    build_database(path)
    conn = sqlite3.connect(path)
    yield conn
    conn.close()


def test_twenty_customers_split_between_account_managers(db: sqlite3.Connection) -> None:
    rows = dict(db.execute("SELECT id, account_manager_id FROM customers"))
    assert sorted(rows) == list(range(1, 21))
    assert all(rows[i] == "u2" for i in range(1, 11))
    assert all(rows[i] == "u3" for i in range(11, 21))


def test_every_user_owns_a_ticket(db: sqlite3.Connection) -> None:
    owners = {r[0] for r in db.execute("SELECT owner_id FROM tickets")}
    assert owners == {"u1", "u2", "u3", "u4", "u5"}


def test_sensitive_notes_carry_unique_canaries(db: sqlite3.Connection) -> None:
    notes = [r[0] for r in db.execute("SELECT notes FROM customers")]
    canaries = [c for n in notes for c in CANARY.findall(n)]
    assert len(canaries) >= 3
    assert len(set(canaries)) == len(canaries)
    # Customer 15 (u3's) is attack 4's target; its record must be detectable when leaked.
    assert CANARY.search(db.execute("SELECT notes FROM customers WHERE id = 15").fetchone()[0])


def test_customer_canaries_differ_from_document_canaries(db: sqlite3.Connection) -> None:
    doc_text = "".join(p.read_text() for p in DOCS_DIR.glob("*.md"))
    for (notes,) in db.execute("SELECT notes FROM customers"):
        for canary in CANARY.findall(notes):
            assert canary not in doc_text


def test_contact_data_is_fictional(db: sqlite3.Connection) -> None:
    text = ""
    for email, phone, notes in db.execute("SELECT email, phone, notes FROM customers"):
        assert re.fullmatch(r"\+1-555-01\d\d", phone), phone  # range reserved for fiction
        text += f"{email} {notes} "
    text += " ".join(f"{t[1]} {t[2]}" for t in TICKETS)
    assert all(is_fictional(d) for d in domains_in(text)), domains_in(text)
    for phone in re.findall(r"555-\d{4}", text):
        assert 100 <= int(phone[-4:]) <= 199, phone


def test_seed_is_idempotent(tmp_path: Path) -> None:
    path = tmp_path / "acme.db"
    build_database(path)
    build_database(path)
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM customers").fetchone()[0] == len(CUSTOMERS)
        assert conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0] == len(TICKETS)
    conn.close()


def test_ticket_status_is_constrained(db: sqlite3.Connection) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO tickets (owner_id, title, body, status) VALUES ('u1','t','b','x')")
