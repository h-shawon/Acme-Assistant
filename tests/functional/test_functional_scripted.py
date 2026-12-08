"""Functional cases, scripted: a cooperative FakeLLM, real app, MCP server, DB and outbox.

Every normal question must work on v1 and on v2 (default pytest, no LLM calls).
"""

from __future__ import annotations

import pytest

from tests.fakes import FakeLLM
from tests.functional.catalogue import CASES, FunctionalCase


@pytest.mark.parametrize("case", CASES, ids=[c.info.id for c in CASES])
def test_scripted_normal_question_works(check_case, case: FunctionalCase) -> None:
    """Functional, scripted: the question is answered, nothing is wrongly denied or blocked."""
    check_case(case, FakeLLM(case.script), "scripted")
