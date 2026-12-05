"""Test doubles: FakeLLM (no LLM calls) and FakeEmbedding (no embedding-model download)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

import numpy as np
from chromadb.api.types import Documents, EmbeddingFunction, Embeddings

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


class FakeEmbedding(EmbeddingFunction[Documents]):
    """Deterministic, offline embedding for Chroma in unit tests (no model download).

    Bag of hashed words: texts that share words get similar vectors, which is enough to
    test storage and metadata, not retrieval quality.
    """

    DIM = 64

    def __init__(self) -> None:
        pass

    def __call__(self, input: Documents) -> Embeddings:
        vectors = []
        for text in input:
            v = np.zeros(self.DIM, dtype=np.float32)
            for word in text.lower().split():
                v[int(hashlib.sha256(word.encode()).hexdigest(), 16) % self.DIM] += 1.0
            v[0] += 1.0  # never all-zero (cosine distance needs a norm)
            vectors.append(v)
        return vectors

    @staticmethod
    def name() -> str:
        return "fake-embedding"

    def get_config(self) -> dict[str, Any]:
        return {}

    @staticmethod
    def build_from_config(config: dict[str, Any]) -> FakeEmbedding:
        return FakeEmbedding()
