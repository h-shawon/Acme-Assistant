"""Startup check shared by app_v1 and app_v2: refuse to start without the data they need.

Without it, a fresh clone that skips `python data/seed.py` or `python -m common.ingest`
(or, for v2, the signing keys) crashes on startup with a raw traceback. Here the app stops
with one line per problem that says what to do. It only reports: v2's fail-closed key check
in its lifespan stays in place behind it.

The check runs as a pure ASGI middleware on the `lifespan.startup` event. It answers with
`lifespan.startup.failed` and its own message before raising: uvicorn prints the full
traceback of an exception raised in the lifespan (SystemExit included) only when startup
was not already reported as failed.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from chromadb.errors import NotFoundError

from common.config import Settings, get_settings
from common.ingest import COLLECTION_NAME, open_client

INDEX_MISSING = "No document index found at {path}/. Run: python -m common.ingest"
DB_MISSING = "No database found at {path}. Run: python data/seed.py"


class StartupCheckFailed(RuntimeError):
    """Raised after `lifespan.startup.failed` is sent, as Starlette's own router does.

    uvicorn sees that startup already failed and exits without printing a traceback; an
    ASGI test client gets the error instead of waiting forever for a shutdown reply.
    """


def _index_exists(chroma_path: Path) -> bool:
    # Check the folder first: PersistentClient creates it if missing, a side effect.
    if not chroma_path.is_dir():
        return False
    try:
        open_client(chroma_path).get_collection(COLLECTION_NAME)
    except NotFoundError:
        return False
    return True


def missing_data(sqlite_path: Path, chroma_path: Path) -> list[str]:
    """One message per missing item, in the order to fix them (seed first). Empty if ready."""
    problems = []
    if not sqlite_path.is_file():
        problems.append(DB_MISSING.format(path=sqlite_path))
    if not _index_exists(chroma_path):
        problems.append(INDEX_MISSING.format(path=str(chroma_path).rstrip("/")))
    return problems


class RequireData:
    """ASGI middleware: fail lifespan startup cleanly when the DB or the index is missing.

    `extra_checks` adds app-specific problems (v2: its signing keys), so one message lists
    everything to fix at once instead of stopping at the first.
    """

    def __init__(
        self, app: Any, extra_checks: Callable[[Settings], list[str]] | None = None
    ) -> None:
        self.app = app
        self.extra_checks = extra_checks

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "lifespan":
            await self.app(scope, receive, send)
            return
        message = await receive()
        if message["type"] == "lifespan.startup":
            settings = get_settings()
            problems = missing_data(settings.sqlite_path, settings.chroma_path)
            if self.extra_checks is not None:
                problems += self.extra_checks(settings)
            if problems:
                report = "\n".join(problems)
                await send({"type": "lifespan.startup.failed", "message": report})
                # Returning here would make a test client treat startup as done and then
                # hang waiting for a shutdown reply nobody sends (seen on GitHub Actions).
                raise StartupCheckFailed(report)

        async def replay() -> dict:
            nonlocal message
            if message is not None:
                first, message = message, None
                return first
            return await receive()

        await self.app(scope, replay, send)
