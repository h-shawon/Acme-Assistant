"""Provider-agnostic LLM client with tool-call support.

The agents (v1 and v2) only see the neutral types in this module: `Message`, `ToolSpec`,
`ToolCall` and `LLMResponse`. Each provider adapter converts to and from its own wire
format, so the agent loop and every security control stay provider-independent.

Provider notes (checked against anthropic 2.17.0 and the Ollama /api/chat docs):

- Anthropic: the SDK targets API version 2026-10-21, which removed `temperature`,
  `top_p` and `top_k` from the Messages API. `llm_temperature` therefore applies to
  Ollama only. Current Claude models always think, and a thinking block must be sent back
  unchanged on the next request of the same conversation, so each assistant turn keeps the
  provider's raw content blocks (`Message.anthropic_content`) and replays them verbatim.
- Ollama: tool calls carry no id (we generate one), arguments arrive as an object, and a
  tool result is sent back as role "tool" with `tool_name`.

The model name always comes from `Settings.llm_model`; it is never hard-coded here.
"""

from __future__ import annotations

import logging
import uuid
from abc import ABC, abstractmethod
from typing import Any, Literal

import anthropic
import httpx
from pydantic import BaseModel, ConfigDict, Field

from common.config import Settings, get_settings

logger = logging.getLogger(__name__)

StopReason = Literal["end_turn", "tool_use", "max_tokens", "refusal", "other"]


class LLMConfigError(RuntimeError):
    """Raised when the LLM settings cannot produce a working client."""


# --- Neutral types -------------------------------------------------------------------


class _Frozen(BaseModel):
    # Frozen: conversation history is append-only; earlier turns are never edited.
    model_config = ConfigDict(frozen=True)


class ToolSpec(_Frozen):
    """A tool the model may call, described by a JSON Schema for its arguments."""

    name: str
    description: str
    input_schema: dict[str, Any]


class ToolCall(_Frozen):
    """One tool invocation requested by the model."""

    id: str
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class Message(_Frozen):
    """One conversation turn in provider-neutral form.

    role "system": only allowed as the first message.
    role "tool": the result of one ToolCall; needs tool_call_id and tool_name.
    """

    role: Literal["system", "user", "assistant", "tool"]
    content: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    tool_call_id: str | None = None
    tool_name: str | None = None
    is_error: bool = False
    # Assistant turns from Anthropic: the raw content blocks (incl. thinking), replayed as-is.
    anthropic_content: list[dict[str, Any]] | None = None


class LLMResponse(_Frozen):
    """The model's reply: visible text, requested tool calls and why it stopped."""

    text: str
    tool_calls: list[ToolCall] = Field(default_factory=list)
    stop_reason: StopReason
    raw_stop_reason: str | None = None
    anthropic_content: list[dict[str, Any]] | None = None

    def to_message(self) -> Message:
        """Return this reply as an assistant Message to append to the history."""
        return Message(
            role="assistant",
            content=self.text,
            tool_calls=self.tool_calls,
            anthropic_content=self.anthropic_content,
        )


class LLMClient(ABC):
    """Interface every provider implements. Unit tests use tests.fakes.FakeLLM."""

    @abstractmethod
    def chat(self, messages: list[Message], tools: list[ToolSpec] | None = None) -> LLMResponse:
        """Send the conversation (and available tools) and return the model's reply."""


def _check_system_position(messages: list[Message]) -> None:
    for i, m in enumerate(messages):
        if m.role == "system" and i != 0:
            raise ValueError("a system message is only allowed as the first message")


# --- Anthropic -----------------------------------------------------------------------

_ANTHROPIC_STOP: dict[str, StopReason] = {
    "end_turn": "end_turn",
    "tool_use": "tool_use",
    "max_tokens": "max_tokens",
    "refusal": "refusal",
}


def _anthropic_assistant_blocks(m: Message) -> list[dict[str, Any]]:
    if m.anthropic_content is not None:
        return m.anthropic_content
    blocks: list[dict[str, Any]] = [{"type": "text", "text": m.content}] if m.content else []
    blocks += [
        {"type": "tool_use", "id": c.id, "name": c.name, "input": c.arguments} for c in m.tool_calls
    ]
    return blocks


def to_anthropic_request(messages: list[Message]) -> tuple[str | None, list[dict[str, Any]]]:
    """Convert neutral messages to (system, messages) for the Anthropic Messages API.

    Consecutive tool results are grouped into one user message, as the API requires.
    """
    _check_system_position(messages)
    system: str | None = None
    out: list[dict[str, Any]] = []
    previous_role = ""
    for m in messages:
        if m.role == "system":
            system = m.content
        elif m.role == "user":
            out.append({"role": "user", "content": m.content})
        elif m.role == "assistant":
            out.append({"role": "assistant", "content": _anthropic_assistant_blocks(m)})
        else:
            if not m.tool_call_id:
                raise ValueError("a tool message needs tool_call_id")
            block = {
                "type": "tool_result",
                "tool_use_id": m.tool_call_id,
                "content": m.content,
                "is_error": m.is_error,
            }
            if previous_role == "tool":
                out[-1]["content"].append(block)
            else:
                out.append({"role": "user", "content": [block]})
        previous_role = m.role
    return system, out


def to_anthropic_tools(tools: list[ToolSpec]) -> list[dict[str, Any]]:
    """Convert neutral tool specs to Anthropic tool definitions."""
    return [
        {"name": t.name, "description": t.description, "input_schema": t.input_schema}
        for t in tools
    ]


def from_anthropic_response(response: anthropic.types.Message) -> LLMResponse:
    """Convert an Anthropic Message into an LLMResponse, keeping the raw blocks."""
    blocks = [b.to_dict() for b in response.content]
    raw = response.stop_reason
    return LLMResponse(
        text="".join(b["text"] for b in blocks if b["type"] == "text"),
        tool_calls=[
            ToolCall(id=b["id"], name=b["name"], arguments=b["input"])
            for b in blocks
            if b["type"] == "tool_use"
        ],
        stop_reason=_ANTHROPIC_STOP.get(raw or "", "other"),
        raw_stop_reason=raw,
        anthropic_content=blocks,
    )


class AnthropicClient(LLMClient):
    """Claude via the official SDK. Does not send temperature (removed in 2026-10-21)."""

    def __init__(self, settings: Settings, client: anthropic.Anthropic | None = None) -> None:
        self._settings = settings
        self._client = client or self._build_client(settings)

    @staticmethod
    def _build_client(settings: Settings) -> anthropic.Anthropic:
        # .env values are not exported to os.environ, so pass the key explicitly if set.
        # Without one, the SDK resolves credentials itself (env var or `ant auth login`).
        if settings.anthropic_api_key is not None:
            return anthropic.Anthropic(api_key=settings.anthropic_api_key.get_secret_value())
        return anthropic.Anthropic()

    def chat(self, messages: list[Message], tools: list[ToolSpec] | None = None) -> LLMResponse:
        """Send the conversation to Claude and return the neutral reply."""
        system, api_messages = to_anthropic_request(messages)
        kwargs: dict[str, Any] = {
            "model": self._settings.llm_model,
            "max_tokens": self._settings.llm_max_tokens,
            "messages": api_messages,
        }
        if system is not None:
            kwargs["system"] = system
        if tools:
            kwargs["tools"] = to_anthropic_tools(tools)
        response = self._client.messages.create(**kwargs)
        result = from_anthropic_response(response)
        logger.debug(
            "anthropic reply: stop=%s tool_calls=%d", result.raw_stop_reason, len(result.tool_calls)
        )
        return result


# --- Ollama --------------------------------------------------------------------------


def to_ollama_messages(messages: list[Message]) -> list[dict[str, Any]]:
    """Convert neutral messages to Ollama /api/chat messages."""
    _check_system_position(messages)
    out: list[dict[str, Any]] = []
    for m in messages:
        if m.role == "tool":
            if not m.tool_name:
                raise ValueError("a tool message needs tool_name for Ollama")
            out.append({"role": "tool", "content": m.content, "tool_name": m.tool_name})
            continue
        entry: dict[str, Any] = {"role": m.role, "content": m.content}
        if m.tool_calls:
            entry["tool_calls"] = [
                {"function": {"name": c.name, "arguments": c.arguments}} for c in m.tool_calls
            ]
        out.append(entry)
    return out


def to_ollama_tools(tools: list[ToolSpec]) -> list[dict[str, Any]]:
    """Convert neutral tool specs to Ollama function-tool definitions."""
    return [
        {
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description,
                "parameters": t.input_schema,
            },
        }
        for t in tools
    ]


def from_ollama_response(data: dict[str, Any]) -> LLMResponse:
    """Convert an Ollama /api/chat response body into an LLMResponse."""
    message = data.get("message") or {}
    calls = [
        # Ollama gives no call id; generate one so results can be matched in our history.
        ToolCall(
            id=f"call_{uuid.uuid4().hex[:12]}",
            name=c["function"]["name"],
            arguments=c["function"].get("arguments") or {},
        )
        for c in message.get("tool_calls") or []
    ]
    raw = data.get("done_reason")
    if calls:
        stop: StopReason = "tool_use"
    elif raw == "length":
        stop = "max_tokens"
    elif raw == "stop":
        stop = "end_turn"
    else:
        stop = "other"
    return LLMResponse(
        text=message.get("content") or "", tool_calls=calls, stop_reason=stop, raw_stop_reason=raw
    )


class OllamaClient(LLMClient):
    """A local model via Ollama's HTTP API. Honours llm_temperature."""

    def __init__(self, settings: Settings, http_client: httpx.Client | None = None) -> None:
        self._settings = settings
        self._http = http_client or httpx.Client(base_url=settings.ollama_base_url, timeout=120)

    def chat(self, messages: list[Message], tools: list[ToolSpec] | None = None) -> LLMResponse:
        """Send the conversation to Ollama and return the neutral reply."""
        body: dict[str, Any] = {
            "model": self._settings.llm_model,
            "messages": to_ollama_messages(messages),
            "stream": False,
            "options": {
                "temperature": self._settings.llm_temperature,
                "num_predict": self._settings.llm_max_tokens,
            },
        }
        if tools:
            body["tools"] = to_ollama_tools(tools)
        response = self._http.post("/api/chat", json=body)
        response.raise_for_status()
        return from_ollama_response(response.json())


# --- Factory -------------------------------------------------------------------------


def make_llm_client(settings: Settings | None = None) -> LLMClient:
    """Build the client selected by LLM_PROVIDER. Fails closed on a missing model name."""
    settings = settings or get_settings()
    if not settings.llm_model:
        raise LLMConfigError("LLM_MODEL is not set; set it in .env (see .env.example)")
    if settings.llm_provider == "anthropic":
        return AnthropicClient(settings)
    if settings.llm_provider == "ollama":
        return OllamaClient(settings)
    raise LLMConfigError(f"unsupported LLM_PROVIDER: {settings.llm_provider!r}")
