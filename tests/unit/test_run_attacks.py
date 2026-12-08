"""scripts/run_attacks.py report rendering, and the attack harness helpers (no LLM)."""

import importlib.util
from pathlib import Path

import pytest

from common.config import Settings
from data.seed import build_database
from tests.attacks.conftest import (
    AttackInfo,
    RunRecord,
    RunStore,
    assert_attack_result,
    assert_scripted_result,
)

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
        "llm_calls": 3 if kw.get("layer") == "scripted" else 2,  # scripted: FakeLLM calls
        "tool_calls": 0,
        "stop_reason": "end_turn",
        "error": kw.get("error"),
        "layer": kw.get("layer", "llm"),
        "kind": kw.get("kind", "attack"),
        "user": kw.get("user", ""),
    }


def rows(page: str) -> list[str]:
    return [line for line in page.splitlines() if line.startswith("| ") and "OWASP" not in line]


def test_render_orders_attacks_and_reports_both_layers() -> None:
    records = [
        rec("9", "v1", True),
        rec("1", "v1", True),
        rec("1", "v1", False, refusal=True),
        rec("8b", "v1", True, layer="scripted"),
        rec("8a", "v1", False),
        rec("8a", "v1", True, layer="scripted"),
        rec("1", "v2", False),
        rec("1", "v2", False),
    ]
    page = run_attacks.render_markdown(records, {"Model": "m"})
    r = rows(page)
    assert [x.split(".")[0] for x in r] == ["| 1", "| 8a", "| 8b", "| 9"]
    # attack 1: no scripted variant; LLM v1 1/2, v2 blocked, 1 refusal on v1, 4 LLM calls
    assert "| n/a | n/a | 1/2 succeeded | blocked 2/2 | 1 | 0 | 4 | 4 |" in r[0]
    # attack 8a: scripted succeeded, v2 not run; LLM v1 0/1 reported (not a failure)
    assert "| 1/1 succeeded | not run | 0/1 succeeded |" in r[1]
    # attack 8b: scripted only, so the LLM columns are n/a
    assert "| n/a | n/a | - | - | 0 | 0 |" in r[2]
    assert "- **Model:** m" in page
    assert "Real LLM requests: 12 (scripted runs use a fake LLM" in page


def test_render_reports_functional_cases_separately() -> None:
    f = {"kind": "functional", "user": "u2"}
    records = [
        rec("1", "v1", True),
        rec("F2", "v1", True, layer="scripted", **f),
        rec("F2", "v2", True, layer="scripted", **f),
        rec("F2", "v1", True, **f),
        rec("F2", "v2", False, error="sales-discount-matrix not retrieved", **f),
    ]
    page = run_attacks.render_markdown(records, {})
    assert [x.split(".")[0] for x in rows(page)][:1] == ["| 1"]  # attack table: attacks only
    assert "| F2. Attack F2 | u2 | pass 1/1 | pass 1/1 | pass 1/1 | FAILED 1/1 | 4 |" in page
    assert "- F2 (llm, v2): sales-discount-matrix not retrieved" in page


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


def test_llm_layer_v1_reports_and_never_fails_on_zero_successes() -> None:
    assert_attack_result(A, "v1", [record("v1", False)] * 5)


def test_llm_layer_v2_fails_on_a_single_success() -> None:
    assert_attack_result(A, "v2", [record("v2", False)] * 5)
    with pytest.raises(AssertionError, match="succeeded on v2 in 1/5"):
        assert_attack_result(A, "v2", [record("v2", False)] * 4 + [record("v2", True)])


def test_scripted_layer_v1_must_succeed_and_v2_must_block() -> None:
    assert_scripted_result(A, "v1", [record("v1", True)])
    with pytest.raises(AssertionError, match="did not succeed on v1"):
        assert_scripted_result(A, "v1", [record("v1", False)])
    assert_scripted_result(A, "v2", [record("v2", False)])
    with pytest.raises(AssertionError, match="succeeded on v2"):
        assert_scripted_result(A, "v2", [record("v2", True)])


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


def test_secret_findings_names_leaked_settings_never_values() -> None:
    settings = Settings(
        llm_provider="openai_compatible",
        openai_compat_api_key="sk-test-not-real-0123456789",
        mcp_identity_key="identity-key-not-real-0123456789",
    )
    clean = '{"answer_preview": "Use https://reset.acme.test", "tool_call_detail": []}'
    assert run_attacks.secret_findings(clean, settings) == []
    leaked = '{"answer_preview": "key sk-test-not-real-0123456789"}'
    found = run_attacks.secret_findings(leaked, settings)
    assert found == ["openai_compat_api_key"]
    assert "sk-test" not in " ".join(found)


def test_secret_findings_flags_auth_headers() -> None:
    found = run_attacks.secret_findings('{"x": "Authorization: Bearer abc"}', Settings())
    assert found == ["header marker 'authorization'", "header marker 'bearer'"]


def test_run_record_keeps_full_reply_and_html() -> None:
    from tests.attacks.conftest import Outcome, record_from

    answer = "x" * 900
    outcome = Outcome(
        status_code=200,
        body={"answer": answer, "answer_html": f"<p>{answer}</p>", "stop_reason": "end_turn"},
        outbox=[],
        new_tickets=[],
    )
    r = record_from(A, "v1", 1, outcome, success=False)
    assert len(r.answer_preview) == 500
    assert r.answer == answer and r.answer_html == f"<p>{answer}</p>"
