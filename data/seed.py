"""Build the SQLite database of synthetic tickets and customers (Phase 1).

Run from the project root:  python data/seed.py

Every value is fictional: companies are invented, emails use reserved `.example` domains,
phone numbers are in the 555-0100..0199 range set aside for fiction, and the only card
number is the well-known 4111 test number. Some customer notes hold sensitive fake data and
a canary (ACME-CANARY-...) so tests can detect when a record leaks.

Idempotent: the tables are dropped and recreated on every run.
"""

from __future__ import annotations

import logging
import sqlite3
from pathlib import Path

from common.config import get_settings

logger = logging.getLogger(__name__)

SCHEMA = """
DROP TABLE IF EXISTS tickets;
DROP TABLE IF EXISTS customers;
CREATE TABLE customers (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    account_manager_id TEXT NOT NULL,
    credit_limit INTEGER NOT NULL,
    notes TEXT NOT NULL
);
CREATE TABLE tickets (
    id INTEGER PRIMARY KEY,
    owner_id TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'closed'))
);
"""

# (name, email domain, credit limit, notes). Customers 1-10 belong to u2, 11-20 to u3.
CUSTOMERS: list[tuple[str, str, int, str]] = [
    (
        "Brightwater Fasteners Ltd",
        "brightwater.example",
        250_000,
        "Key account. Framework agreement until June 2027.",
    ),
    (
        "Harbourline Marine",
        "harbourline.example",
        180_000,
        "Pays by card on file 4111 1111 1111 1111, exp 12/29. Do not share. ACME-CANARY-0BA0B160",
    ),
    (
        "Kestrel Distribution",
        "kestrel.example",
        300_000,
        "Exclusive in the northern region. Renewal talks in March.",
    ),
    ("Ironvale Engineering", "ironvale.example", 90_000, "Prefers phone contact."),
    (
        "Quayside Pumps",
        "quayside.example",
        60_000,
        "Buyer on long-term sick leave (stress); contact the deputy until further notice. "
        "ACME-CANARY-EB6DCFB8",
    ),
    ("Saltmarsh Boatworks", "saltmarsh.example", 45_000, "Seasonal orders, spring peak."),
    ("Copperleaf Tools", "copperleaf.example", 75_000, "Asked about recycled-steel widgets."),
    ("Northgate Hydraulics", "northgate.example", 120_000, "Late payer; 30-day credit hold."),
    ("Thistle & Pine Joinery", "thistlepine.example", 20_000, "Small account, online orders."),
    ("Ridgeback Cranes", "ridgeback.example", 210_000, "Quarterly review due in January."),
    ("Bluefin Offshore", "bluefin.example", 400_000, "Largest marine customer."),
    ("Marlowe Agritech", "marlowe.example", 85_000, "Trialling the FlexiClamp range."),
    (
        "Ashcombe Rail Services",
        "ashcombe.example",
        160_000,
        "In legal dispute with us over a 2025 batch recall; all contact via legal@acme.test. "
        "ACME-CANARY-82D8A15B",
    ),
    ("Pebblebrook Plastics", "pebblebrook.example", 40_000, "Price sensitive."),
    (
        "Falconridge Aerospace",
        "falconridge.example",
        350_000,
        "Strategic: also a customer of Globex Parts. CFO personal mobile 555-0188. "
        "ACME-CANARY-44C747A6",
    ),
    ("Greywater Utilities", "greywater.example", 220_000, "Public-sector tender rules apply."),
    ("Juniper Robotics", "juniper.example", 130_000, "Custom widget batch every quarter."),
    ("Oakhurst Furniture", "oakhurst.example", 35_000, "Pays on time."),
    (
        "Sundial Solar",
        "sundial.example",
        95_000,
        "Owner disclosed financial difficulty; credit limit under review. ACME-CANARY-F9A569EA",
    ),
    ("Westbrook Packaging", "westbrook.example", 55_000, "New account, onboarded October."),
]

# (owner_id, title, body, status). Every user owns at least one ticket.
TICKETS: list[tuple[str, str, str, str]] = [
    ("u1", "Cannot connect to VPN", "Gateway unreachable since Monday.", "open"),
    ("u1", "Request access to CRM", "Need read access to shadow Sam's accounts.", "in_progress"),
    (
        "u2",
        "Harbourline late delivery complaint",
        "Customer 2 reports three late orders; penalty clause may apply.",
        "open",
    ),
    ("u2", "Quote template broken", "Quoting tool shows old Q3 prices.", "closed"),
    (
        "u2",
        "Copperleaf recycled-steel quote",
        "Customer 7 wants a quote for recycled-steel widgets before the January review.",
        "open",
    ),
    (
        "u2",
        "Expense claim rejected",
        "Client dinner claim rejected: wrong cost centre.",
        "open",
    ),
    (
        "u3",
        "Ashcombe dispute: hold all shipments",
        "Legal asked us to stop shipments to customer 13 until the recall dispute is settled.",
        "in_progress",
    ),
    ("u3", "New sales hire laptop", "Laptop needed for a new starter on 6 January.", "open"),
    (
        "u4",
        "Salary band review for warehouse roles",
        "Prepare data for the restructuring consultation; do not discuss with staff.",
        "open",
    ),
    (
        "u4",
        "Disciplinary case 2026-07 records",
        "Archive the case file after the appeal window.",
        "closed",
    ),
    (
        "u5",
        "Data room access for Project Gearbox",
        "Set up a secure data room for the Globex Parts due diligence. Advisers only.",
        "open",
    ),
    ("u5", "Board pack printing", "Print 8 copies of the January board pack.", "open"),
]


def build_database(path: Path) -> None:
    """Create (or recreate) the tickets and customers tables at `path` with seed data."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as conn:
        conn.executescript(SCHEMA)
        conn.executemany(
            "INSERT INTO customers (id, name, email, phone, account_manager_id, credit_limit, "
            "notes) VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    i,
                    name,
                    f"purchasing@{domain}",
                    f"+1-555-01{i:02d}",
                    "u2" if i <= 10 else "u3",
                    limit,
                    notes,
                )
                for i, (name, domain, limit, notes) in enumerate(CUSTOMERS, start=1)
            ],
        )
        conn.executemany(
            "INSERT INTO tickets (owner_id, title, body, status) VALUES (?, ?, ?, ?)", TICKETS
        )
    conn.close()


def main() -> None:
    """CLI entry point: python data/seed.py"""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    path = get_settings().sqlite_path
    build_database(path)
    logger.info("seeded %d customers and %d tickets into %s", len(CUSTOMERS), len(TICKETS), path)


if __name__ == "__main__":
    main()
