"""Shared fixtures. Every test runs with an isolated environment and fresh settings."""

import os

import pytest

from common.config import Settings, get_settings

# Env vars that configure this app or the Anthropic SDK. Removed for every test so a
# developer's real keys, model or profile can never reach a unit test.
_ISOLATED_PREFIXES = ("LLM_", "ANTHROPIC_", "OLLAMA_", "OPENAI_COMPAT_")
_ISOLATED_NAMES = {
    "MCP_IDENTITY_KEY",
    "SESSION_SIGNING_KEY",
    "SQLITE_PATH",
    "CHROMA_PATH",
    "OUTBOX_PATH",
    "AUDIT_PATH",
}


@pytest.fixture(autouse=True)
def isolated_settings(monkeypatch: pytest.MonkeyPatch):
    """Strip app/SDK env vars, ignore any .env file, and reset the settings cache."""
    for name in list(os.environ):
        if name.startswith(_ISOLATED_PREFIXES) or name in _ISOLATED_NAMES:
            monkeypatch.delenv(name)
    # Settings() must not read the developer's real .env during tests.
    monkeypatch.setitem(Settings.model_config, "env_file", None)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def anyio_backend() -> str:
    """Async tests (marked @pytest.mark.anyio) run on asyncio only."""
    return "asyncio"


@pytest.fixture
def seeded_store(tmp_path, monkeypatch: pytest.MonkeyPatch):
    """A fresh seeded SQLite DB and empty outbox in tmp_path, wired in through settings."""
    from data.seed import build_database

    db, outbox = tmp_path / "acme.db", tmp_path / "outbox"
    build_database(db)
    monkeypatch.setenv("SQLITE_PATH", str(db))
    monkeypatch.setenv("OUTBOX_PATH", str(outbox))
    get_settings.cache_clear()
    return db, outbox
