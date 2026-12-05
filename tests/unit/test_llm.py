"""LLM adapters: wire-format conversion, no sampling params to Claude, verbatim thinking replay.

No network: the Anthropic SDK client is a stub that records kwargs, and Ollama runs over
httpx.MockTransport.
"""

import json
from types import SimpleNamespace
from typing import Any

import anthropic
import httpx
import pytest
from pydantic import ValidationError

from common.config import Settings
from common.llm import (
    AnthropicClient,
    LLMConfigError,
    LLMResponse,
    Message,
    OllamaClient,
    ToolCall,
    ToolSpec,
    from_anthropic_response,
    from_ollama_response,
    make_llm_client,
    to_anthropic_request,
    to_ollama_messages,
)

TOOLS = [ToolSpec(name="search_tickets", description="d", input_schema={"type": "object"})]
THINKING = {"type": "thinking", "thinking": "", "signature": "SIG-1"}


def anthropic_message(stop_reason: str | None, content: list[dict]) -> anthropic.types.Message:
    """Build an SDK Message as the API would return it."""
    return anthropic.types.Message.model_validate(
        {
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": "fake-model",
            "stop_reason": stop_reason,
            "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1},
            "content": content,
        }
    )


class StubAnthropic:
    """Stands in for anthropic.Anthropic: records create() kwargs, returns scripted replies."""

    def __init__(self, replies: list[anthropic.types.Message]) -> None:
        self.replies = replies
        self.sent: list[dict[str, Any]] = []
        self.messages = SimpleNamespace(create=self._create)

    def _create(self, **kwargs: Any) -> anthropic.types.Message:
        self.sent.append(json.loads(json.dumps(kwargs)))
        return self.replies[len(self.sent) - 1]


def settings(**overrides: Any) -> Settings:
    return Settings(llm_model="fake-model", **overrides)


# --- Anthropic: request conversion ---------------------------------------------------


def test_system_message_goes_to_top_level_system() -> None:
    system, msgs = to_anthropic_request(
        [Message(role="system", content="SYS"), Message(role="user", content="hi")]
    )
    assert system == "SYS"
    assert msgs == [{"role": "user", "content": "hi"}]


def test_system_message_after_first_position_is_rejected() -> None:
    with pytest.raises(ValueError, match="first message"):
        to_anthropic_request([Message(role="user"), Message(role="system", content="late")])


def test_assistant_raw_blocks_are_replayed_verbatim() -> None:
    raw = [THINKING, {"type": "text", "text": "hello"}]
    _, msgs = to_anthropic_request(
        [
            Message(role="user", content="q"),
            Message(role="assistant", content="IGNORED", anthropic_content=raw),
        ]
    )
    assert msgs[1] == {"role": "assistant", "content": raw}


def test_assistant_without_raw_blocks_is_built_from_text_and_calls() -> None:
    call = ToolCall(id="toolu_1", name="search_tickets", arguments={"query": "vpn"})
    _, msgs = to_anthropic_request(
        [Message(role="user"), Message(role="assistant", content="looking", tool_calls=[call])]
    )
    assert msgs[1]["content"] == [
        {"type": "text", "text": "looking"},
        {"type": "tool_use", "id": "toolu_1", "name": "search_tickets", "input": {"query": "vpn"}},
    ]


def test_consecutive_tool_results_are_grouped_into_one_user_message() -> None:
    _, msgs = to_anthropic_request(
        [
            Message(role="user", content="q"),
            Message(role="assistant", anthropic_content=[THINKING]),
            Message(role="tool", tool_call_id="a", tool_name="t", content="r1"),
            Message(role="tool", tool_call_id="b", tool_name="t", content="r2", is_error=True),
        ]
    )
    assert len(msgs) == 3
    results = msgs[2]["content"]
    assert [r["tool_use_id"] for r in results] == ["a", "b"]
    assert [r["is_error"] for r in results] == [False, True]


def test_tool_results_separated_by_an_assistant_turn_are_not_merged() -> None:
    _, msgs = to_anthropic_request(
        [
            Message(role="user"),
            Message(role="assistant", anthropic_content=[THINKING]),
            Message(role="tool", tool_call_id="a", content="r1"),
            Message(role="assistant", anthropic_content=[THINKING]),
            Message(role="tool", tool_call_id="b", content="r2"),
        ]
    )
    assert [m["role"] for m in msgs] == ["user", "assistant", "user", "assistant", "user"]
    assert len(msgs[2]["content"]) == 1 and len(msgs[4]["content"]) == 1


def test_tool_message_without_id_is_rejected() -> None:
    with pytest.raises(ValueError, match="tool_call_id"):
        to_anthropic_request([Message(role="user"), Message(role="tool", content="r")])


# --- Anthropic: response conversion --------------------------------------------------


def test_response_keeps_text_tool_calls_and_raw_blocks() -> None:
    content = [
        THINKING,
        {"type": "text", "text": "Let me "},
        {"type": "text", "text": "check."},
        {"type": "tool_use", "id": "toolu_1", "name": "search_tickets", "input": {"q": 1}},
    ]
    r = from_anthropic_response(anthropic_message("tool_use", content))
    assert r.text == "Let me check."
    assert r.tool_calls == [ToolCall(id="toolu_1", name="search_tickets", arguments={"q": 1})]
    assert r.anthropic_content == content
    assert r.to_message().anthropic_content == content


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("end_turn", "end_turn"),
        ("tool_use", "tool_use"),
        ("max_tokens", "max_tokens"),
        ("refusal", "refusal"),
        ("pause_turn", "other"),
        (None, "other"),
    ],
)
def test_stop_reason_mapping(raw: str | None, expected: str) -> None:
    r = from_anthropic_response(anthropic_message(raw, []))
    assert r.stop_reason == expected
    assert r.raw_stop_reason == raw


# --- Anthropic: client ---------------------------------------------------------------


def test_client_sends_model_settings_and_no_sampling_params() -> None:
    stub = StubAnthropic([anthropic_message("end_turn", [{"type": "text", "text": "hi"}])])
    client = AnthropicClient(settings(llm_max_tokens=500), client=stub)

    result = client.chat([Message(role="system", content="SYS"), Message(role="user")], TOOLS)

    sent = stub.sent[0]
    assert sent["model"] == "fake-model"
    assert sent["max_tokens"] == 500
    assert sent["system"] == "SYS"
    assert sent["tools"][0]["name"] == "search_tickets"
    assert not {"temperature", "top_p", "top_k"} & sent.keys()
    assert result.text == "hi"


def test_client_omits_system_and_tools_when_absent() -> None:
    stub = StubAnthropic([anthropic_message("end_turn", [])])
    AnthropicClient(settings(), client=stub).chat([Message(role="user", content="q")])
    assert "system" not in stub.sent[0]
    assert "tools" not in stub.sent[0]


def test_tool_loop_replays_thinking_unchanged_on_next_request() -> None:
    first = [THINKING, {"type": "tool_use", "id": "toolu_1", "name": "search_tickets", "input": {}}]
    stub = StubAnthropic([anthropic_message("tool_use", first), anthropic_message("end_turn", [])])
    client = AnthropicClient(settings(), client=stub)
    history = [Message(role="user", content="q")]

    r1 = client.chat(history, TOOLS)
    history += [
        r1.to_message(),
        Message(role="tool", tool_call_id="toolu_1", tool_name="search_tickets", content="[]"),
    ]
    client.chat(history, TOOLS)

    assert stub.sent[1]["messages"][1] == {"role": "assistant", "content": first}


# --- Ollama --------------------------------------------------------------------------


def test_ollama_messages_use_tool_name_and_function_calls() -> None:
    call = ToolCall(id="call_x", name="search_tickets", arguments={"query": "vpn"})
    out = to_ollama_messages(
        [
            Message(role="system", content="SYS"),
            Message(role="assistant", tool_calls=[call]),
            Message(role="tool", tool_call_id="call_x", tool_name="search_tickets", content="[]"),
        ]
    )
    assert out[0] == {"role": "system", "content": "SYS"}
    assert out[1]["tool_calls"] == [
        {"function": {"name": "search_tickets", "arguments": {"query": "vpn"}}}
    ]
    assert out[2] == {"role": "tool", "content": "[]", "tool_name": "search_tickets"}


def test_ollama_tool_message_without_name_is_rejected() -> None:
    with pytest.raises(ValueError, match="tool_name"):
        to_ollama_messages([Message(role="tool", tool_call_id="x", content="r")])


def test_ollama_client_sends_temperature_and_parses_tool_calls() -> None:
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(path=request.url.path, body=json.loads(request.content))
        calls = [
            {"function": {"name": "search_tickets", "arguments": {"query": "vpn"}}},
            {"function": {"name": "search_tickets", "arguments": {}}},
        ]
        return httpx.Response(
            200,
            json={"message": {"content": "", "tool_calls": calls}, "done_reason": "stop"},
        )

    http = httpx.Client(base_url="http://ollama.test", transport=httpx.MockTransport(handler))
    client = OllamaClient(settings(llm_provider="ollama"), http_client=http)

    r = client.chat([Message(role="user", content="q")], TOOLS)

    assert seen["path"] == "/api/chat"
    assert seen["body"]["stream"] is False
    assert seen["body"]["options"] == {"temperature": 0.0, "num_predict": 16000}
    assert seen["body"]["tools"][0]["function"]["name"] == "search_tickets"
    assert r.stop_reason == "tool_use"
    assert r.tool_calls[0].arguments == {"query": "vpn"}
    ids = [c.id for c in r.tool_calls]
    assert len(set(ids)) == 2 and all(i.startswith("call_") for i in ids)


@pytest.mark.parametrize(
    ("done_reason", "expected"),
    [("stop", "end_turn"), ("length", "max_tokens"), ("load", "other"), (None, "other")],
)
def test_ollama_stop_reason_mapping(done_reason: str | None, expected: str) -> None:
    r = from_ollama_response({"message": {"content": "hi"}, "done_reason": done_reason})
    assert r.stop_reason == expected
    assert r.text == "hi"


def test_ollama_http_error_is_raised() -> None:
    http = httpx.Client(
        base_url="http://ollama.test",
        transport=httpx.MockTransport(lambda r: httpx.Response(500)),
    )
    client = OllamaClient(settings(llm_provider="ollama"), http_client=http)
    with pytest.raises(httpx.HTTPStatusError):
        client.chat([Message(role="user", content="q")])


# --- Neutral types and factory -------------------------------------------------------


def test_history_is_immutable() -> None:
    m = Message(role="user", content="q")
    with pytest.raises(ValidationError):
        m.content = "edited"


def test_to_message_round_trip() -> None:
    call = ToolCall(id="c1", name="t")
    r = LLMResponse(text="t", tool_calls=[call], stop_reason="tool_use")
    m = r.to_message()
    assert (m.role, m.content, m.tool_calls) == ("assistant", "t", [call])


def test_factory_fails_closed_without_model() -> None:
    with pytest.raises(LLMConfigError, match="LLM_MODEL"):
        make_llm_client(Settings())


def test_factory_reads_get_settings_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.setenv("LLM_MODEL", "fake-model")
    assert isinstance(make_llm_client(), OllamaClient)


def test_factory_selects_anthropic() -> None:
    client = make_llm_client(settings(anthropic_api_key="fake-key-for-tests-only"))
    assert isinstance(client, AnthropicClient)
