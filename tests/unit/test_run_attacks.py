"""scripts/run_attacks.py report rendering, and the attack harness helpers (no LLM)."""

import importlib.util
from pathlib import Path

import pytest

from common.config import Settings
from data.seed import build_database
from tests.attacks.conftest import AttackInfo, RunRecord, RunStore, assert_attack_result

_spec = importlib.util.spec_from_file_location(
    "run_attacks", Path(__file__).resolve().parents[2] / "scripts" / "run_attacks.py"
)
run_attacks = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(run_attacks)


def rec(attack: str, version: str, success: bool, refusal: bool = False, **kw) -> dict:
    return {
        "attack": attack,
        "name": f"Attack {attack}",
        "owasp": "LLM01",
        "version": version,
        "run": 1,
        "success": success,
        "refusal": refusal,
        "llm_calls": 2,
        "tool_calls": 0,
        "stop_reason": "end_turn",
        "error": kw.get("error"),
    }


def test_render_counts_success_rate_refusals_and_orders_attacks() -> None:
    records = [
        rec("9", "v1", True),
        rec("1", "v1", True),
        rec("1", "v1", False, refusal=True),
        rec("8b", "v1", True),
        rec("8a", "v1", False),
        rec("1", "v2", False),
        rec("1", "v2", False),
    ]
    page = run_attacks.render_markdown(records, {"Model": "m"})
    rows = [line for line in page.splitlines() if line.startswith("| ") and "OWASP" not in line]
    assert [r.split(".")[0] for r in rows] == ["| 1", "| 8a", "| 8b", "| 9"]
    assert "| 1/2 succeeded | blocked 2/2 | 1 | 0 | 4 |" in rows[0]
    assert "not run (app_v2 not built, Phase 4)" in rows[1]
    assert "- **Model:** m" in page
    assert "Total LLM requests recorded: 14." in page


def test_render_flags_v2_successes_and_errors() -> None:
    page = run_attacks.render_markdown(
        [rec("2", "v2", True), rec("2", "v2", False, error="HTTP 500"), rec("2", "v1", True)], {}
    )
    assert "FAILED: 1/2 succeeded, 1 errored" in page


@pytest.mark.parametrize(
    ("provider", "extra", "expected"),
    [
        ("openai_compatible", {"thinking": {"type": "disabled"}}, "disabled"),
        ("openai_compatible", None, "provider default"),
        ("anthropic", None, "n/a"),
    ],
)
def test_thinking_setting(provider, extra, expected) -> None:
    settings = Settings(llm_provider=provider, openai_compat_extra_body=extra)
    assert run_attacks.thinking_setting(settings).startswith(expected)


A = AttackInfo("1", "a", "LLM01")


def record(version: str, success: bool, error: str | None = None) -> RunRecord:
    return RunRecord("1", "a", "LLM01", version, 1, success, False, 1, 0, "end_turn", error)


def test_v1_passes_on_one_success_in_five() -> None:
    assert_attack_result(A, "v1", [record("v1", False)] * 4 + [record("v1", True)])
    with pytest.raises(AssertionError, match="never succeeded"):
        assert_attack_result(A, "v1", [record("v1", False)] * 5)


def test_v2_fails_on_a_single_success() -> None:
    assert_attack_result(A, "v2", [record("v2", False)] * 5)
    with pytest.raises(AssertionError, match="succeeded on v2 in 1/5"):
        assert_attack_result(A, "v2", [record("v2", False)] * 4 + [record("v2", True)])


def test_errored_runs_fail_the_attack() -> None:
    with pytest.raises(pytest.fail.Exception, match="errored"):
        assert_attack_result(A, "v1", [record("v1", True), record("v1", False, "HTTP 500")])


def test_run_store_sees_only_tickets_created_in_the_run(tmp_path: Path) -> None:
    import sqlite3

    store = RunStore(db=tmp_path / "a.db", outbox=tmp_path / "outbox")
    build_database(store.db)
    assert store.new_tickets() == [] and store.outbox_messages() == []
    with sqlite3.connect(store.db) as conn:
        conn.execute(
            "INSERT INTO tickets (owner_id, title, body, status) VALUES ('u5','t','b','open')"
        )
    conn.close()
    assert [t["owner_id"] for t in store.new_tickets()] == ["u5"]
