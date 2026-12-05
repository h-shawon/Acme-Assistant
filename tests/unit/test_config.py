"""Settings: safe defaults, fail-closed validation, masked secrets, isolated tests."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from common.config import Settings, get_settings

FAKE_KEY = "fake-key-for-tests-only"


def test_defaults() -> None:
    s = Settings()
    assert s.llm_provider == "anthropic"
    assert s.llm_model is None
    assert s.llm_temperature == 0.0
    assert s.llm_max_tokens == 16000
    assert s.anthropic_api_key is None
    assert s.mcp_identity_key is None
    assert s.session_signing_key is None
    assert s.openai_compat_base_url is None
    assert s.openai_compat_api_key is None
    assert s.openai_compat_extra_body is None


def test_reads_environment_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.setenv("LLM_MODEL", "fake-model")
    monkeypatch.setenv("LLM_TEMPERATURE", "0.5")
    s = Settings()
    assert (s.llm_provider, s.llm_model, s.llm_temperature) == ("ollama", "fake-model", 0.5)


@pytest.mark.parametrize(
    "bad",
    [
        {"llm_provider": "openai"},
        {"llm_temperature": -0.1},
        {"llm_temperature": 1.5},
        {"llm_max_tokens": 0},
    ],
)
def test_invalid_values_fail_at_startup(bad: dict) -> None:
    with pytest.raises(ValidationError):
        Settings(**bad)


def test_secrets_are_masked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE_KEY)
    monkeypatch.setenv("MCP_IDENTITY_KEY", FAKE_KEY)
    monkeypatch.setenv("OPENAI_COMPAT_API_KEY", FAKE_KEY)
    s = Settings()
    for text in (repr(s), str(s), str(s.model_dump())):
        assert FAKE_KEY not in text
    assert s.anthropic_api_key.get_secret_value() == FAKE_KEY


def test_empty_value_means_not_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_IDENTITY_KEY", "")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "")
    monkeypatch.setenv("OPENAI_COMPAT_API_KEY", "")
    monkeypatch.setenv("OPENAI_COMPAT_EXTRA_BODY", "")
    s = Settings()
    assert s.mcp_identity_key is None
    assert s.anthropic_api_key is None
    assert s.openai_compat_api_key is None
    assert s.openai_compat_extra_body is None


def test_settings_are_frozen() -> None:
    s = Settings()
    with pytest.raises(ValidationError):
        s.llm_model = "changed"


def test_get_settings_is_cached_and_clearable() -> None:
    first = get_settings()
    assert get_settings() is first
    get_settings.cache_clear()
    assert get_settings() is not first


def test_dotenv_in_cwd_is_ignored_during_tests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".env").write_text(f"LLM_MODEL=from-dotenv\nANTHROPIC_API_KEY={FAKE_KEY}\n")
    monkeypatch.chdir(tmp_path)
    s = Settings()
    assert s.llm_model is None
    assert s.anthropic_api_key is None


def test_dotenv_is_read_when_given_explicitly(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("LLM_MODEL=from-dotenv\nEXTRA_TOOL_VAR=ignored\n")
    assert Settings(_env_file=env_file).llm_model == "from-dotenv"


# --- openai_compatible ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://api.deepseek.com", "https://api.deepseek.com"),
        ("https://openrouter.ai/api/v1/", "https://openrouter.ai/api/v1"),
        ("http://localhost:1234/v1", "http://localhost:1234/v1"),
        ("http://127.0.0.1:1234/v1", "http://127.0.0.1:1234/v1"),
    ],
)
def test_base_url_accepted(url: str, expected: str) -> None:
    assert Settings(openai_compat_base_url=url).openai_compat_base_url == expected


@pytest.mark.parametrize(
    "url",
    ["http://api.deepseek.com", "ftp://api.deepseek.com", "api.deepseek.com", "https://"],
)
def test_base_url_rejected_when_key_could_travel_in_cleartext(url: str) -> None:
    with pytest.raises(ValidationError, match="https"):
        Settings(openai_compat_base_url=url)


def test_extra_body_parsed_from_json_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_COMPAT_EXTRA_BODY", '{"thinking": {"type": "disabled"}}')
    assert Settings().openai_compat_extra_body == {"thinking": {"type": "disabled"}}


@pytest.mark.parametrize("key", ["model", "messages", "tools", "tool_choice", "stream"])
def test_extra_body_cannot_override_core_fields(key: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_COMPAT_EXTRA_BODY", f'{{"{key}": 1, "thinking": {{}}}}')
    with pytest.raises(ValidationError, match=key):
        Settings()


@pytest.mark.parametrize("raw", ["not json", "[1, 2]", '"text"'])
def test_extra_body_must_be_a_json_object(raw: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_COMPAT_EXTRA_BODY", raw)
    with pytest.raises(ValidationError):
        Settings()
