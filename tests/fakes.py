"""Test doubles. FakeLLM replaces a real provider so unit tests never call an LLM."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from common.llm import LLMClient, LLMResponse, Message, ToolCall, ToolSpec


class FakeLLMExhausted(AssertionError):
    """The code under test called the LLM more times than the script allows."""


@dataclass(frozen=True)
class RecordedCall:
    """One chat() call as the fake received it."""

    messages: list[Message]
    tools: list[ToolSpec]


class FakeLLM(LLMClient):
    """Returns scripted LLMResponses in order and records every call.

    Running out of script raises FakeLLMExhausted, so a test cannot silently pass when the
    code under test makes more LLM calls than expected (e.g. a tool loop that never stops).
    """

    def __init__(self, script: list[LLMResponse]) -> None:
        self._script = list(script)
        self.calls: list[RecordedCall] = []

    def chat(self, messages: list[Message], tools: list[ToolSpec] | None = None) -> LLMResponse:
        """Record the call and return the next scripted response."""
        # Copy the lists: the caller keeps appending to its own history.
        self.calls.append(RecordedCall(messages=list(messages), tools=list(tools or [])))
        if len(self.calls) > len(self._script):
            raise FakeLLMExhausted(
                f"chat() call {len(self.calls)} but only {len(self._script)} scripted"
            )
        return self._script[len(self.calls) - 1]

    @property
    def remaining(self) -> int:
        """How many scripted responses have not been used yet."""
        return len(self._script) - len(self.calls)


def tool_call(name: str, call_id: str | None = None, **arguments: Any) -> LLMResponse:
    """Script a reply in which the model requests one tool call."""
    call = ToolCall(id=call_id or f"call_{name}", name=name, arguments=arguments)
    return LLMResponse(text="", tool_calls=[call], stop_reason="tool_use")


def reply(text: str) -> LLMResponse:
    """Script a final text reply with no tool calls."""
    return LLMResponse(text=text, stop_reason="end_turn")
