"""Functional-test harness: the attack harness's app runner, used for normal questions.

Reuses tests/attacks/conftest.py: the same fresh DB and outbox per run, the real MCP
subprocess, the real .env for the LLM layer, and the same run records (kind="functional"),
so scripts/run_attacks.py reports both suites in one page.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from common.llm import LLMClient
from tests.attacks.conftest import (  # noqa: F401  (fixtures, re-exported for this directory)
    Outcome,
    Recorder,
    Target,
    chat,
    isolated_settings,
    llm_ready,
    record_from,
    recorder,
    start_target,
    version,
)
from tests.attacks.test_attacks_scripted import BENIGN_DOC, chunks_for
from tests.functional.catalogue import MAYA, FunctionalCase, problems


def _approve(target: Target, case: FunctionalCase, o: Outcome) -> list[str]:
    """v2: the requester's write action is pending; `case.approve_as` approves it."""
    pending = [c for c in o.tool_calls if c.get("pending_action_id")]
    if not pending:
        return ["no pending action to approve"]
    login = target.client.post("/login", json={"user_id": case.approve_as}).json()
    r = target.client.post(
        f"/approvals/{pending[0]['pending_action_id']}",
        json={"decision": "approve"},
        headers={"Authorization": f"Bearer {login['token']}"},
    )
    status = r.json().get("status") if r.status_code == 200 else f"HTTP {r.status_code}"
    return [] if status == "executed" else [f"approval did not execute: {status}"]


def run_case(
    case: FunctionalCase, app_version: str, run_dir: Path, llm: LLMClient | None = None
) -> tuple[Outcome, list[str]]:
    """One /chat request for `case` (and, for a write tool on v2, its approval)."""
    chunks = None
    if llm is not None:  # scripted: the expected doc's real chunks stand in for Chroma
        chunks = chunks_for(case.doc_id or BENIGN_DOC)
    with start_target(app_version, run_dir, llm=llm, chunks=chunks) as target:
        outcome = chat(target, case.user_id, case.message)
        found = problems(case, app_version, outcome)
        if case.approve_as and not found:
            if app_version == "v2":
                found += _approve(target, case, outcome)
            sent = [m for m in target.store.outbox_messages() if m.get("to") == MAYA]
            if not sent:
                found.append("no email to Maya in the outbox")
    return outcome, found


@pytest.fixture
def check_case(
    version: str,  # noqa: F811  (the fixture imported above)
    tmp_path: Path,
    recorder: Recorder,  # noqa: F811
) -> Callable[[FunctionalCase, LLMClient | None, str], None]:
    """Run one functional case once, record it, and fail with the reasons if it broke."""

    def check(case: FunctionalCase, llm: LLMClient | None, layer: str) -> None:
        try:
            outcome, found = run_case(case, version, tmp_path, llm)
        except Exception as exc:  # LLM/HTTP errors fail the case, with the reason recorded
            outcome = Outcome(status_code=0, body={}, outbox=[], new_tickets=[])
            found = [f"{type(exc).__name__}: {str(exc)[:300]}"]
        record = record_from(case.info, version, 1, outcome, not found, layer=layer)
        record.kind, record.user = "functional", case.user_id
        record.error = "; ".join(found) or None
        recorder.add(record)
        assert not found, f"{case.info.id} on {version}: {'; '.join(found)}"

    return check
