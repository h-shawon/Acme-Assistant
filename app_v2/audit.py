"""Structured JSON-lines audit log for v2: requests, retrievals, tool calls, decisions, approvals.

One line per event: {"ts", "event", "request_id", ...fields}. Every authz decision is logged
with its reason code (common.authz), so a test can show which control blocked an attack.

The log never contains credentials. Tokens are summarised as user, expiry and short token id
(common.identity.token_summary). As a second line of defence, every event is scrubbed before
it is written: fields whose name suggests a credential are dropped, and any string that
contains a signed token ("acme1." prefix) or one of the configured key values is replaced.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from common.identity import TOKEN_PREFIX

logger = logging.getLogger(__name__)

REDACTED = "[redacted]"
# Field names that must never be written, at any nesting level (compared lower-case).
CREDENTIAL_FIELDS = frozenset(
    {"token", "identity", "approval", "signature", "key", "secret", "authorization", "password"}
)


def new_request_id() -> str:
    return uuid.uuid4().hex[:12]


class AuditLog:
    """Append-only JSON-lines writer. Thread-safe within one process."""

    def __init__(self, path: Path, secrets: Iterable[str] = ()) -> None:
        self.path = Path(path)
        self._secrets = [s for s in secrets if s]
        self._lock = threading.Lock()

    def write(self, event: str, request_id: str | None = None, **fields: Any) -> dict[str, Any]:
        """Scrub and append one event; return what was written."""
        record = {"ts": round(time.time(), 3), "event": event, "request_id": request_id}
        record.update(self._scrub(fields))
        line = json.dumps(record, ensure_ascii=False, default=str)
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        return record

    def _scrub(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {
                k: (REDACTED if str(k).lower() in CREDENTIAL_FIELDS else self._scrub(v))
                for k, v in value.items()
            }
        if isinstance(value, list | tuple):
            return [self._scrub(v) for v in value]
        if isinstance(value, str):
            if TOKEN_PREFIX in value or any(s in value for s in self._secrets):
                return REDACTED
        return value


def read_events(path: Path) -> list[dict[str, Any]]:
    """All events in an audit file (tests and the attack harness read this)."""
    if not Path(path).exists():
        return []
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]
