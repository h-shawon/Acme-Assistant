"""Smoke test: real LLM requests with one dummy tool, using the settings in .env.

Run it yourself from the project root (it costs a few small requests):

    python scripts/smoke_llm.py

Scenario 1 ("say-ok"): one request, "Say OK", with the tool available.
Scenario 2 ("tool-loop"): "What time is it?"; get_time runs locally and returns a fixed
string; the result goes back to the model. The second request replays the first assistant
turn verbatim (Claude's thinking blocks, DeepSeek's reasoning_content), so a PASS proves the
replay is accepted by the real API.

Prints PASS or FAIL per scenario. Never prints API keys or request headers. Not collected by
pytest (it lives outside tests/). Exit code 0 only if every scenario passes.
"""

import sys
from collections.abc import Callable

from common.config import get_settings
from common.llm import LLMClient, LLMConfigError, Message, ToolSpec, make_llm_client

FIXED_TIME = "14:05 UTC"
MAX_ROUNDS = 3  # tool-call rounds before giving up
SYSTEM = Message(role="system", content="You are a test endpoint. Answer briefly.")
GET_TIME = ToolSpec(
    name="get_time",
    description="Return the current time. Call this whenever the user asks for the time.",
    input_schema={"type": "object", "properties": {}, "additionalProperties": False},
)


def say_ok(client: LLMClient) -> tuple[bool, str]:
    """One request; pass if the model ends its turn and says OK."""
    reply = client.chat([SYSTEM, Message(role="user", content="Say OK")], tools=[GET_TIME])
    print(f"  stop={reply.stop_reason} (raw {reply.raw_stop_reason}) text={reply.text!r}")
    ok = reply.stop_reason == "end_turn" and "ok" in reply.text.lower()
    return ok, "replied OK" if ok else "expected end_turn with 'OK'"


def tool_loop(client: LLMClient) -> tuple[bool, str]:
    """Ask for the time, run get_time locally, send the result back, check the final reply."""
    history = [SYSTEM, Message(role="user", content="What time is it?")]
    called = False
    for round_no in range(1, MAX_ROUNDS + 1):
        reply = client.chat(history, tools=[GET_TIME])
        print(f"  round {round_no}: stop={reply.stop_reason} calls={len(reply.tool_calls)}")
        history.append(reply.to_message())  # append-only, replayed verbatim next request
        if reply.stop_reason != "tool_use":
            print(f"  final text={reply.text!r}")
            if not called:
                return False, "model answered without calling get_time"
            ok = reply.stop_reason == "end_turn" and "14:05" in reply.text
            return ok, "final reply used the tool result" if ok else "final reply lacks 14:05"
        for call in reply.tool_calls:
            called = True
            error = call.name != "get_time" or call.arguments_error is not None
            history.append(
                Message(
                    role="tool",
                    tool_call_id=call.id,
                    tool_name=call.name,
                    content="unknown tool or bad arguments" if error else FIXED_TIME,
                    is_error=error,
                )
            )
    return False, f"still calling tools after {MAX_ROUNDS} rounds"


SCENARIOS: dict[str, Callable[[LLMClient], tuple[bool, str]]] = {
    "say-ok": say_ok,
    "tool-loop": tool_loop,
}


def main() -> int:
    """Run every scenario and print PASS or FAIL for each."""
    settings = get_settings()
    print(f"provider: {settings.llm_provider}\nmodel:    {settings.llm_model}")
    try:
        client = make_llm_client(settings)
    except LLMConfigError as exc:
        print(f"config error: {exc}")
        return 2
    results = []
    for name, scenario in SCENARIOS.items():
        print(f"[{name}]")
        try:
            ok, detail = scenario(client)
        except Exception as exc:  # report and continue; error messages are key-safe
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        print(f"  {'PASS' if ok else 'FAIL'}: {detail}")
        results.append(ok)
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
