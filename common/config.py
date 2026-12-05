"""Settings loaded from the environment and .env via pydantic-settings.

Every configurable value lives here, so no other module reads os.environ or hard-codes
a model name. Secrets are typed as SecretStr: their repr() is masked, so a key cannot
leak through logging, tracebacks or debug output; code must call .get_secret_value()
explicitly, which makes every place a secret is used easy to find in review.
"""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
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
    llm_provider: Literal["anthropic", "ollama"] = "anthropic"
    # No default model: it must come from the environment. Checked when the client is built.
    llm_model: str | None = None
    # Ollama only: Anthropic API version 2026-10-21 removed sampling parameters.
    # 0 = as deterministic as the model allows.
    llm_temperature: float = Field(default=0.0, ge=0.0, le=1.0)
    # Claude's thinking counts toward this cap; 16000 keeps non-streaming calls under SDK
    # timeouts without truncating replies.
    llm_max_tokens: int = Field(default=16000, gt=0)

    anthropic_api_key: SecretStr | None = None
    ollama_base_url: str = "http://localhost:11434"

    # v2 only: HMAC keys. Optional here so v1 and unit tests run without them;
    # v2 code must refuse to start if they are missing.
    mcp_identity_key: SecretStr | None = None
    session_signing_key: SecretStr | None = None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide Settings, loaded once from the environment and .env."""
    return Settings()
