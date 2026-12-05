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
    LLMHTTPError,
    LLMResponse,
    Message,
    OllamaClient,
    OpenAICompatClient,
    ToolCall,
    ToolSpec,
    from_anthropic_response,
    from_ollama_response,
    from_openai_response,
    make_llm_client,
    to_anthropic_request,
    to_ollama_messages,
    to_openai_messages,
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


def test_ollama_error_result_is_prefixed() -> None:
    out = to_ollama_messages(
        [Message(role="tool", tool_call_id="x", tool_name="t", content="denied", is_error=True)]
    )
    assert out[0]["content"] == "Error: denied"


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


# --- OpenAI-compatible ---------------------------------------------------------------

OPENAI_URL = "https://llm.example.com/v1"


def openai_body(message: dict[str, Any], finish_reason: str | None = "stop") -> dict[str, Any]:
    """A Chat Completions response body as the API would return it."""
    return {
        "id": "cmpl-1",
        "object": "chat.completion",
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
    }


def openai_call(call_id: str, arguments: str, name: str = "search_tickets") -> dict[str, Any]:
    return {"id": call_id, "type": "function", "function": {"name": name, "arguments": arguments}}


class OpenAIRecorder:
    """MockTransport handler: records each request, answers with scripted bodies."""

    def __init__(self, replies: list[dict[str, Any]]) -> None:
        self.replies = replies
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(200, json=self.replies[len(self.requests) - 1])

    def body(self, i: int) -> dict[str, Any]:
        return json.loads(self.requests[i].content)


def openai_client(recorder: OpenAIRecorder, **overrides: Any) -> OpenAICompatClient:
    """An OpenAICompatClient built by the real constructor, with only the transport mocked."""
    s = settings(llm_provider="openai_compatible", openai_compat_base_url=OPENAI_URL, **overrides)
    client = OpenAICompatClient(s)
    headers = client._http.headers
    client._http = httpx.Client(
        base_url=OPENAI_URL, headers=headers, transport=httpx.MockTransport(recorder)
    )
    return client


def test_openai_client_sends_path_auth_and_sampling_params() -> None:
    rec = OpenAIRecorder([openai_body({"role": "assistant", "content": "OK"})])
    client = openai_client(rec, openai_compat_api_key="fake-key-for-tests-only")

    r = client.chat([Message(role="system", content="SYS"), Message(role="user", content="q")])

    req = rec.requests[0]
    assert req.url.path == "/v1/chat/completions"
    assert req.headers["authorization"] == "Bearer fake-key-for-tests-only"
    body = rec.body(0)
    assert body["model"] == "fake-model"
    assert body["temperature"] == 0.0
    assert body["max_tokens"] == 16000
    assert body["stream"] is False
    assert body["messages"][0] == {"role": "system", "content": "SYS"}
    assert "tools" not in body and "tool_choice" not in body
    assert (r.text, r.stop_reason) == ("OK", "end_turn")


def test_openai_client_without_key_sends_no_auth_header() -> None:
    rec = OpenAIRecorder([openai_body({"role": "assistant", "content": "OK"})])
    openai_client(rec).chat([Message(role="user", content="q")])
    assert "authorization" not in rec.requests[0].headers


def test_openai_client_merges_extra_body_but_core_fields_win() -> None:
    rec = OpenAIRecorder([openai_body({"role": "assistant", "content": "OK"})])
    client = openai_client(rec, openai_compat_extra_body={"thinking": {"type": "disabled"}})
    client.chat([Message(role="user", content="q")], TOOLS)
    body = rec.body(0)
    assert body["thinking"] == {"type": "disabled"}
    assert body["model"] == "fake-model"
    assert body["tools"][0]["function"]["name"] == "search_tickets"


def test_openai_response_parses_tool_calls_and_keeps_raw_message() -> None:
    message = {
        "role": "assistant",
        "content": None,
        "reasoning_content": "think",
        "tool_calls": [openai_call("call_1", '{"query": "vpn"}')],
    }
    r = from_openai_response(openai_body(message, "tool_calls"))
    assert r.text == ""
    assert r.stop_reason == "tool_use"
    expected = ToolCall(id="call_1", name="search_tickets", arguments={"query": "vpn"})
    assert r.tool_calls == [expected]
    assert r.to_message().openai_message == message


@pytest.mark.parametrize(
    ("arguments", "expected_error"),
    [("{not json", "invalid JSON"), ("[1, 2]", "not a JSON object"), ('"vpn"', "not a JSON")],
)
def test_openai_invalid_arguments_are_flagged_not_guessed(
    arguments: str, expected_error: str
) -> None:
    message = {"role": "assistant", "content": None, "tool_calls": [openai_call("c1", arguments)]}
    call = from_openai_response(openai_body(message, "tool_calls")).tool_calls[0]
    assert call.arguments == {}
    assert expected_error in (call.arguments_error or "")


def test_openai_empty_arguments_mean_no_arguments() -> None:
    message = {"role": "assistant", "content": None, "tool_calls": [openai_call("c1", "")]}
    call = from_openai_response(openai_body(message, "tool_calls")).tool_calls[0]
    assert (call.arguments, call.arguments_error) == ({}, None)


@pytest.mark.parametrize(
    ("finish_reason", "expected"),
    [
        ("stop", "end_turn"),
        ("length", "max_tokens"),
        ("content_filter", "refusal"),
        ("insufficient_system_resource", "other"),
        (None, "other"),
    ],
)
def test_openai_stop_reason_mapping(finish_reason: str | None, expected: str) -> None:
    r = from_openai_response(openai_body({"role": "assistant", "content": "x"}, finish_reason))
    assert r.stop_reason == expected
    assert r.raw_stop_reason == finish_reason


def test_openai_response_without_choices_is_rejected() -> None:
    with pytest.raises(ValueError, match="no choices"):
        from_openai_response({"choices": []})


def test_openai_tool_loop_replays_reasoning_content_unchanged() -> None:
    """DeepSeek returns HTTP 400 if reasoning_content is not sent back when tools are used."""
    first = {
        "role": "assistant",
        "content": "",
        "reasoning_content": "I should search.",
        "tool_calls": [openai_call("call_1", '{"query":  "vpn"}')],  # odd spacing kept
    }
    rec = OpenAIRecorder(
        [openai_body(first, "tool_calls"), openai_body({"role": "assistant", "content": "done"})]
    )
    client = openai_client(rec)
    history = [Message(role="user", content="q")]

    r1 = client.chat(history, TOOLS)
    history += [
        r1.to_message(),
        Message(role="tool", tool_call_id="call_1", tool_name="search_tickets", content="[]"),
    ]
    client.chat(history, TOOLS)

    sent = rec.body(1)["messages"]
    assert sent[1] == first
    assert sent[2] == {"role": "tool", "tool_call_id": "call_1", "content": "[]"}


def test_openai_assistant_without_raw_message_is_built_from_calls() -> None:
    call = ToolCall(id="c1", name="search_tickets", arguments={"query": "vpn"})
    out = to_openai_messages([Message(role="assistant", tool_calls=[call])])
    assert out[0] == {
        "role": "assistant",
        "content": None,
        "tool_calls": [openai_call("c1", '{"query": "vpn"}')],
    }


def test_openai_error_result_is_prefixed() -> None:
    out = to_openai_messages(
        [Message(role="tool", tool_call_id="c1", content="not allowed", is_error=True)]
    )
    assert out[0]["content"] == "Error: not allowed"


def test_openai_tool_message_without_id_is_rejected() -> None:
    with pytest.raises(ValueError, match="tool_call_id"):
        to_openai_messages([Message(role="tool", content="r")])


def test_openai_system_message_after_first_position_is_rejected() -> None:
    with pytest.raises(ValueError, match="first message"):
        to_openai_messages([Message(role="user"), Message(role="system", content="late")])


def test_openai_http_error_has_status_and_body_but_never_the_key() -> None:
    key = "fake-key-for-tests-only"
    # Some APIs echo the key in a 401 body; the padding checks the 1000-char truncation.
    body = f"Incorrect API key provided: {key}. " + "x" * 2000
    rec = OpenAIRecorder([])
    client = openai_client(rec, openai_compat_api_key=key)
    client._http._transport = httpx.MockTransport(lambda r: httpx.Response(401, text=body))

    with pytest.raises(LLMHTTPError) as info:
        client.chat([Message(role="user", content="q")])

    err = info.value
    text = str(err)
    assert err.status_code == 401
    assert "HTTP 401" in text and "Incorrect API key provided" in text
    assert key not in text and "Bearer" not in text
    assert "[REDACTED]" in text
    assert err.__cause__ is None  # not chained to httpx's error, which holds the request
    assert len(text) < 1100


def test_factory_selects_openai_compatible() -> None:
    s = settings(llm_provider="openai_compatible", openai_compat_base_url=OPENAI_URL)
    assert isinstance(make_llm_client(s), OpenAICompatClient)


def test_factory_fails_closed_without_openai_base_url() -> None:
    with pytest.raises(LLMConfigError, match="OPENAI_COMPAT_BASE_URL"):
        make_llm_client(settings(llm_provider="openai_compatible"))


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
