"""Fixtures shared by the v2 unit tests."""

from pathlib import Path

import pytest

from common.config import get_settings

# Test-only keys (35 and 37 bytes); never used outside unit tests.
SESSION_KEY = "session-unit-test-key-0123456789abc"
MCP_KEY = "mcp-identity-unit-test-key-0123456789"


@pytest.fixture
def v2_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Valid v2 keys and an audit file in tmp_path. Returns the audit path.

    The DB and outbox already point at a temp directory (tests/conftest.py).
    """
    audit = tmp_path / "audit.log"
    monkeypatch.setenv("SESSION_SIGNING_KEY", SESSION_KEY)
    monkeypatch.setenv("MCP_IDENTITY_KEY", MCP_KEY)
    monkeypatch.setenv("AUDIT_PATH", str(audit))
    get_settings.cache_clear()
    return audit
