"""Human-approval queue for send_email and create_ticket, stored in SQLite.

The agent never executes a write tool. It records a pending action with the exact (already
stripped) arguments and tells the model the action is waiting. A manager in the requester's
department, or an exec, then approves or rejects it through POST /approvals/{id}; only then
does the app call the MCP server, as the requester, with a single-use approval token bound
to that action id, tool and arguments (common.identity.issue_approval). The server verifies
the token and records the id, so an approved action runs at most once.

State machine (each transition is one conditional UPDATE, so two approvers racing for the
same action cannot both win):  pending -> approved -> executed | failed;  pending -> rejected;
pending -> expired once `ttl_seconds` (default 24 h) have passed since it was requested. An
expired action is never listed and can never be approved.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

Status = Literal["pending", "approved", "rejected", "executed", "failed", "expired"]
DEFAULT_TTL_SECONDS = 24 * 3600
WRITE_TOOLS = frozenset({"send_email", "create_ticket"})

SCHEMA = """
CREATE TABLE IF NOT EXISTS pending_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    requester_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    arguments TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    created_ts REAL NOT NULL,
    decided_by TEXT,
    decided_at TEXT,
    outcome TEXT
)
"""


class PendingAction(BaseModel):
    """One requested write action and where it is in the approval flow."""

    id: int
    requester_id: str
    tool: str
    arguments: dict[str, Any]
    status: Status
    created_at: str
    created_ts: float  # unix seconds; expiry is computed from this, not from the ISO text
    decided_by: str | None = None
    decided_at: str | None = None
    outcome: str | None = None  # reason code after execution or failure


def _now() -> str:
    return datetime.now(UTC).isoformat()


class ApprovalQueue:
    """Pending actions in SQLite. Every write is parameterised and conditional on status."""

    def __init__(
        self,
        db_path: Path,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.db_path = Path(db_path)
        self.ttl_seconds, self.clock = ttl_seconds, clock
        self._run(SCHEMA, ())

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _run(self, sql: str, params: tuple) -> sqlite3.Cursor:
        conn = self._connect()
        try:
            with conn:
                return conn.execute(sql, params)
        finally:
            conn.close()

    def create(self, requester_id: str, tool: str, arguments: dict[str, Any]) -> PendingAction:
        if tool not in WRITE_TOOLS:
            raise ValueError(f"{tool} does not need approval")
        cur = self._run(
            "INSERT INTO pending_actions"
            " (requester_id, tool, arguments, status, created_at, created_ts)"
            " VALUES (?, ?, ?, 'pending', ?, ?)",
            (requester_id, tool, json.dumps(arguments, sort_keys=True), _now(), self.clock()),
        )
        action = self.get(cur.lastrowid)
        if action is None:  # cannot happen after a successful INSERT; fail loudly if it does
            raise RuntimeError("pending action vanished after insert")
        return action

    def get(self, action_id: int) -> PendingAction | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM pending_actions WHERE id = ?", (action_id,)
            ).fetchone()
        finally:
            conn.close()
        return _from_row(row) if row else None

    def _cutoff(self) -> float:
        """Actions created at or before this time have expired."""
        return self.clock() - self.ttl_seconds

    def is_expired(self, action: PendingAction) -> bool:
        return action.status == "expired" or (
            action.status == "pending" and action.created_ts <= self._cutoff()
        )

    def pending(self) -> list[PendingAction]:
        """Pending actions that have not expired."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM pending_actions WHERE status = 'pending' AND created_ts > ?"
                " ORDER BY id",
                (self._cutoff(),),
            ).fetchall()
        finally:
            conn.close()
        return [_from_row(r) for r in rows]

    def decide(self, action_id: int, approver_id: str, status: Status) -> bool:
        """pending -> approved | rejected, only while unexpired. False if it lost a race or
        expired in the meantime (the expiry is re-checked inside the same UPDATE)."""
        cur = self._run(
            "UPDATE pending_actions SET status = ?, decided_by = ?, decided_at = ?"
            " WHERE id = ? AND status = 'pending' AND created_ts > ?",
            (status, approver_id, _now(), action_id, self._cutoff()),
        )
        return cur.rowcount == 1

    def expire(self, action_id: int) -> None:
        """pending -> expired (recorded when someone tries to decide an expired action)."""
        self._run(
            "UPDATE pending_actions SET status = 'expired', decided_at = ?"
            " WHERE id = ? AND status = 'pending' AND created_ts <= ?",
            (_now(), action_id, self._cutoff()),
        )

    def finish(self, action_id: int, status: Status, outcome: str) -> None:
        """approved -> executed | failed, with the outcome reason."""
        self._run(
            "UPDATE pending_actions SET status = ?, outcome = ?"
            " WHERE id = ? AND status = 'approved'",
            (status, outcome, action_id),
        )


def _from_row(row: sqlite3.Row) -> PendingAction:
    return PendingAction(**{**dict(row), "arguments": json.loads(row["arguments"])})
