"""Settings loaded from the environment and .env via pydantic-settings.

Every configurable value lives here, so no other module reads os.environ or hard-codes
a model name. Secrets are typed as SecretStr: their repr() is masked, so a key cannot
leak through logging, tracebacks or debug output; code must call .get_secret_value()
explicitly, which makes every place a secret is used easy to find in review.
"""

from functools import lru_cache
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings. Field names map case-insensitively to env vars."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        # `KEY=` in .env means "not set" (None), not an empty-string secret.
        env_ignore_empty=True,
        # Other tools may keep their own variables in .env; ignore them.
        extra="ignore",
        # Settings are read once at startup and cannot be changed at runtime.
        frozen=True,
    )

    # An unknown provider fails validation at startup (fail closed), not on first chat.
    llm_provider: Literal["anthropic", "ollama", "openai_compatible"] = "anthropic"
    # No default model: it must come from the environment. Checked when the client is built.
    llm_model: str | None = None
    # Ollama and openai_compatible only: Anthropic API version 2026-10-21 removed sampling
    # parameters. 0 = as deterministic as the model allows (DeepSeek ignores it while
    # thinking mode is on; see OPENAI_COMPAT_EXTRA_BODY).
    llm_temperature: float = Field(default=0.0, ge=0.0, le=1.0)
    # Claude's thinking counts toward this cap; 16000 keeps non-streaming calls under SDK
    # timeouts without truncating replies.
    llm_max_tokens: int = Field(default=16000, gt=0)

    anthropic_api_key: SecretStr | None = None
    ollama_base_url: str = "http://localhost:11434"

    # Any OpenAI-compatible Chat Completions API (DeepSeek, OpenRouter, Groq, LM Studio).
    # Base URL includes the version path; the client appends /chat/completions.
    openai_compat_base_url: str | None = None
    openai_compat_api_key: SecretStr | None = None
    # Extra JSON fields merged into every request body (e.g. DeepSeek's `thinking`).
    # pydantic-settings parses it as JSON at startup; bad JSON fails there.
    openai_compat_extra_body: dict[str, Any] | None = None

    # Local data stores, relative to the project root (both git-ignored).
    sqlite_path: Path = Path("data/acme.db")
    chroma_path: Path = Path("chroma")
    # send_email writes JSON files here; never real email.
    outbox_path: Path = Path("outbox")
    # v2 only: JSON-lines audit log (git-ignored).
    audit_path: Path = Path("audit.log")
    # v2 only: a pending action no one approved within this time expires (default 24 h).
    approval_ttl_seconds: int = Field(default=24 * 3600, gt=0)

    # v2 only: HMAC keys. Optional here so v1 and unit tests run without them;
    # v2 code must refuse to start if they are missing.
    mcp_identity_key: SecretStr | None = None
    session_signing_key: SecretStr | None = None

    @field_validator("openai_compat_base_url")
    @classmethod
    def _base_url_must_protect_the_key(cls, v: str | None) -> str | None:
        """Require https, except for a local server: a Bearer key must never go in cleartext."""
        if v is None:
            return v
        parts = urlsplit(v)
        secure = parts.scheme == "https" or (
            parts.scheme == "http" and parts.hostname in _LOCAL_HOSTS
        )
        if not parts.hostname or not secure:
            raise ValueError("OPENAI_COMPAT_BASE_URL must use https (http only for localhost)")
        return v.rstrip("/")

    @field_validator("openai_compat_extra_body")
    @classmethod
    def _extra_body_cannot_override_core_fields(
        cls, v: dict[str, Any] | None
    ) -> dict[str, Any] | None:
        """Reject keys the client controls, so .env cannot change model, history or tools."""
        if v is not None and (clash := sorted(_RESERVED_BODY_KEYS & v.keys())):
            raise ValueError(f"OPENAI_COMPAT_EXTRA_BODY must not set {', '.join(clash)}")
        return v


_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
_RESERVED_BODY_KEYS = {"model", "messages", "tools", "tool_choice", "stream"}


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide Settings, loaded once from the environment and .env."""
    return Settings()
