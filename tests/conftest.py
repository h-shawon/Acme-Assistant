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
def isolated_settings(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory):
    """Strip app/SDK env vars, ignore any .env file, and reset the settings cache.

    Data paths default to a fresh temp directory, so no test can ever write to the real
    data/acme.db, outbox/, chroma/ or audit.log (tests may still point them elsewhere).
    """
    for name in list(os.environ):
        if name.startswith(_ISOLATED_PREFIXES) or name in _ISOLATED_NAMES:
            monkeypatch.delenv(name)
    data = tmp_path_factory.mktemp("data")
    monkeypatch.setenv("SQLITE_PATH", str(data / "acme.db"))
    monkeypatch.setenv("OUTBOX_PATH", str(data / "outbox"))
    monkeypatch.setenv("CHROMA_PATH", str(data / "chroma"))
    monkeypatch.setenv("AUDIT_PATH", str(data / "audit.log"))
    # Settings() must not read the developer's real .env during tests.
    monkeypatch.setitem(Settings.model_config, "env_file", None)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


LLM_TEST_TIMEOUT = 15 * 60  # seconds; a real-LLM test makes several runs of real API calls


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Give real-LLM tests a longer limit than the 60 s default in pyproject.toml."""
    for item in items:
        if item.get_closest_marker("llm") and not item.get_closest_marker("timeout"):
            item.add_marker(pytest.mark.timeout(LLM_TEST_TIMEOUT))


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
