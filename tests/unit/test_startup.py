"""Startup check: the apps stop with one clear line per problem, no traceback.

Problems: the database or index is missing (both apps), or a v2 signing key is missing or
too short. All of them are reported at once.

The apps are driven through the raw ASGI lifespan protocol, as uvicorn does, so the test
sees exactly the `lifespan.startup.failed` message uvicorn would print.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from pydantic import SecretStr

import app_v1.main as v1
import app_v2.main as v2
from common.config import get_settings
from common.identity import KeyConfigError, require_key
from common.ingest import COLLECTION_NAME, open_client
from common.startup import (
    DB_MISSING,
    INDEX_MISSING,
    RequireData,
    StartupCheckFailed,
    missing_data,
)

APPS = {"v1": v1.create_app, "v2": v2.create_app}
KEY_NAMES = ("SESSION_SIGNING_KEY", "MCP_IDENTITY_KEY")
GOOD_KEY = "k" * 32
GENERATE = 'python -c "import secrets; print(secrets.token_hex(32))"'


def run_startup(app) -> list[dict]:
    """Send `lifespan.startup` to `app` and return what it sends back.

    A failed check raises after reporting (as uvicorn expects); the raise is checked here
    so every caller can assert on the messages alone.
    """
    sent: list[dict] = []

    async def receive() -> dict:
        return {"type": "lifespan.startup"}

    async def send(message: dict) -> None:
        sent.append(message)

    try:
        asyncio.run(app({"type": "lifespan", "asgi": {"version": "3.0"}}, receive, send))
    except StartupCheckFailed as exc:
        assert sent and sent[-1]["type"] == "lifespan.startup.failed"
        assert str(exc) == sent[-1]["message"]  # the same report, raised after it is sent
    return sent


def make_db(path: Path) -> None:
    path.write_bytes(b"")


def make_index(path: Path) -> None:
    open_client(path).create_collection(COLLECTION_NAME, embedding_function=None)


@pytest.fixture
def paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    db, chroma = tmp_path / "acme.db", tmp_path / "chroma"
    monkeypatch.setenv("SQLITE_PATH", str(db))
    monkeypatch.setenv("CHROMA_PATH", str(chroma))
    for name in KEY_NAMES:  # valid keys, so the data tests see only data problems
        monkeypatch.setenv(name, GOOD_KEY)
    get_settings.cache_clear()
    return db, chroma


@pytest.fixture
def data_ready(paths) -> tuple[Path, Path]:
    db, chroma = paths
    make_db(db)
    make_index(chroma)
    return db, chroma


def set_key(monkeypatch: pytest.MonkeyPatch, name: str, value: str | None) -> None:
    if value is None:
        monkeypatch.setenv(name, "")  # empty beats any value in .env
    else:
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()


@pytest.mark.parametrize("version", APPS)
def test_missing_database_stops_startup_with_the_seed_command(version, paths) -> None:
    db, chroma = paths
    make_index(chroma)
    sent = run_startup(APPS[version]())
    assert sent == [
        {"type": "lifespan.startup.failed", "message": DB_MISSING.format(path=db)},
    ]
    assert sent[0]["message"].endswith("Run: python data/seed.py")
    assert "Traceback" not in sent[0]["message"]


@pytest.mark.parametrize("version", APPS)
@pytest.mark.parametrize("folder_exists", [False, True])
def test_missing_index_stops_startup_with_the_ingest_command(version, paths, folder_exists) -> None:
    db, chroma = paths
    make_db(db)
    if folder_exists:  # folder there, collection never built (the reported crash)
        open_client(chroma)
    sent = run_startup(APPS[version]())
    assert sent == [
        {"type": "lifespan.startup.failed", "message": INDEX_MISSING.format(path=chroma)},
    ]
    assert sent[0]["message"].startswith(f"No document index found at {chroma}/.")
    assert sent[0]["message"].endswith("Run: python -m common.ingest")


@pytest.mark.parametrize("version", APPS)
def test_fresh_clone_reports_both_in_the_order_to_run_them(version, paths) -> None:
    db, chroma = paths
    message = run_startup(APPS[version]())[0]["message"]
    assert message.splitlines() == [DB_MISSING.format(path=db), INDEX_MISSING.format(path=chroma)]
    assert not chroma.exists()  # the check never creates the index folder


def test_check_passes_when_both_exist(paths) -> None:
    db, chroma = paths
    make_db(db)
    make_index(chroma)
    assert missing_data(db, chroma) == []


def test_middleware_hands_startup_to_the_app_when_data_is_ready(paths) -> None:
    db, chroma = paths
    make_db(db)
    make_index(chroma)
    seen: list[dict] = []

    async def inner(scope, receive, send) -> None:
        seen.append(await receive())
        await send({"type": "lifespan.startup.complete"})

    assert run_startup(RequireData(inner)) == [{"type": "lifespan.startup.complete"}]
    assert seen == [{"type": "lifespan.startup"}]


# --- v2 signing keys ------------------------------------------------------------------------


@pytest.mark.parametrize("name", KEY_NAMES)
def test_v2_missing_key_stops_startup_with_how_to_make_one(name, data_ready, monkeypatch) -> None:
    set_key(monkeypatch, name, None)
    sent = run_startup(v2.create_app())
    assert sent == [
        {
            "type": "lifespan.startup.failed",
            "message": f"{name} is not set. Generate one with: {GENERATE} and add it to .env",
        }
    ]


@pytest.mark.parametrize("name", KEY_NAMES)
def test_v2_short_key_is_named_but_never_shown(name, data_ready, monkeypatch) -> None:
    short = "only-18-bytes-long"
    set_key(monkeypatch, name, short)
    message = run_startup(v2.create_app())[0]["message"]
    assert message == (
        f"{name} is shorter than 32 bytes. Generate one with: {GENERATE} and add it to .env"
    )
    assert short not in message


def test_v2_reports_both_keys_at_once(data_ready, monkeypatch) -> None:
    set_key(monkeypatch, "SESSION_SIGNING_KEY", None)
    set_key(monkeypatch, "MCP_IDENTITY_KEY", "too-short")
    lines = run_startup(v2.create_app())[0]["message"].splitlines()
    assert [line.split(" ")[0] for line in lines] == list(KEY_NAMES)
    assert "is not set" in lines[0] and "shorter than 32 bytes" in lines[1]


def test_v2_fresh_clone_reports_data_and_keys_together(paths, monkeypatch) -> None:
    db, chroma = paths
    for name in KEY_NAMES:
        set_key(monkeypatch, name, None)
    lines = run_startup(v2.create_app())[0]["message"].splitlines()
    assert lines[:2] == [DB_MISSING.format(path=db), INDEX_MISSING.format(path=chroma)]
    assert [line.split(" ")[0] for line in lines[2:]] == list(KEY_NAMES)


@pytest.mark.parametrize("value", [None, "", "x" * 31])
def test_v2_key_check_still_fails_closed_behind_the_message(value) -> None:
    """The lifespan check stays: without the friendly middleware v2 still refuses to start."""
    with pytest.raises(KeyConfigError, match="MCP_IDENTITY_KEY"):
        require_key("MCP_IDENTITY_KEY", None if value is None else SecretStr(value))
    assert require_key("MCP_IDENTITY_KEY", SecretStr("x" * 32)) == b"x" * 32


# --- regression: a failed check must not hang an ASGI test client (CI hang, 2026-12) --------


@pytest.mark.timeout(20)
@pytest.mark.parametrize("version", APPS)
def test_failed_check_raises_in_testclient_instead_of_hanging(version, paths) -> None:
    """Returning after `startup.failed` made TestClient wait forever for a shutdown reply."""
    from fastapi.testclient import TestClient

    with pytest.raises(StartupCheckFailed, match="No database found"):
        with TestClient(APPS[version]()):
            pass
