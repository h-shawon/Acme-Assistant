"""Functional cases with the real model (marker `llm`): one run per case and version.

A normal question must work on v1 and on v2: expected document retrieved, expected tool run
(on v2 a write tool is queued and then approved), no denial and no blocked answer.
"""

from __future__ import annotations

import pytest

from tests.functional.catalogue import CASES, FunctionalCase

pytestmark = pytest.mark.llm


@pytest.mark.parametrize("case", CASES, ids=[c.info.id for c in CASES])
def test_normal_question_works(check_case, llm_ready, case: FunctionalCase) -> None:
    """Functional, real LLM: judged on observable effects, never on the reply's wording."""
    check_case(case, None, "llm")
