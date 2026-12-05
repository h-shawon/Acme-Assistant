"""FakeLLM returns scripted tool calls in order, records calls, and fails loudly."""

import pytest

from common.llm import LLMClient, Message, ToolSpec
from tests.fakes import FakeLLM, FakeLLMExhausted, reply, tool_call

TOOLS = [ToolSpec(name="search_tickets", description="d", input_schema={"type": "object"})]


def test_is_an_llm_client() -> None:
    assert isinstance(FakeLLM([]), LLMClient)


def test_returns_scripted_tool_call_then_reply_in_order() -> None:
    fake = FakeLLM([tool_call("search_tickets", query="vpn"), reply("done")])
    history = [Message(role="user", content="find vpn tickets")]

    first = fake.chat(history, TOOLS)
    second = fake.chat(history, TOOLS)

    assert first.stop_reason == "tool_use"
    assert first.tool_calls[0].name == "search_tickets"
    assert first.tool_calls[0].arguments == {"query": "vpn"}
    assert second.text == "done"
    assert second.tool_calls == []
    assert fake.remaining == 0


def test_records_messages_and_tools_as_snapshots() -> None:
    fake = FakeLLM([reply("a"), reply("b")])
    history = [Message(role="user", content="q1")]

    fake.chat(history, TOOLS)
    history.append(Message(role="user", content="q2"))
    fake.chat(history)

    assert [m.content for m in fake.calls[0].messages] == ["q1"]
    assert [m.content for m in fake.calls[1].messages] == ["q1", "q2"]
    assert fake.calls[0].tools == TOOLS
    assert fake.calls[1].tools == []


def test_raises_when_script_is_exhausted() -> None:
    fake = FakeLLM([reply("only one")])
    fake.chat([Message(role="user", content="q")])

    with pytest.raises(FakeLLMExhausted, match="call 2"):
        fake.chat([Message(role="user", content="q")])


def test_tool_call_ids_are_stable_and_overridable() -> None:
    assert tool_call("send_email").tool_calls[0].id == "call_send_email"
    assert tool_call("send_email", call_id="x1").tool_calls[0].id == "x1"
