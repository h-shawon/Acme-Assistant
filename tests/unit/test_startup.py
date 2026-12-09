"""Startup check: both apps stop with one clear line, no traceback, when data is missing.

The apps are driven through the raw ASGI lifespan protocol, as uvicorn does, so the test
sees exactly the `lifespan.startup.failed` message uvicorn would print.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

import app_v1.main as v1
import app_v2.main as v2
from common.config import get_settings
from common.ingest import COLLECTION_NAME, open_client
from common.startup import DB_MISSING, INDEX_MISSING, RequireData, missing_data

APPS = {"v1": v1.create_app, "v2": v2.create_app}


def run_startup(app) -> list[dict]:
    """Send `lifespan.startup` to `app` and return what it sends back."""
    sent: list[dict] = []

    async def receive() -> dict:
        return {"type": "lifespan.startup"}

    async def send(message: dict) -> None:
        sent.append(message)

    asyncio.run(app({"type": "lifespan", "asgi": {"version": "3.0"}}, receive, send))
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
    get_settings.cache_clear()
    return db, chroma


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
