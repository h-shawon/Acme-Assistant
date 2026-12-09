"""Shared helpers for the v1 and v2 chat pages: the stylesheet and the "Act as" options.

Only presentation is shared. Each app keeps its own page template and script, so v1's
deliberately unsafe rendering can never end up in v2.
"""

from __future__ import annotations

import html
from collections.abc import Iterable
from pathlib import Path

from common.users import User

CSS_PATH = Path(__file__).with_name("ui.css")


def page_template(path: Path) -> str:
    """Read a page template and inline the shared stylesheet (one self-contained page)."""
    return path.read_text(encoding="utf-8").replace("{{CSS}}", CSS_PATH.read_text("utf-8"))


def user_options(users: Iterable[User]) -> str:
    """<option> elements for the "Act as" selector; every value is HTML-escaped."""
    return "".join(
        f'<option value="{html.escape(u.id)}" data-name="{html.escape(u.name)}"'
        f' data-role="{html.escape(u.role)}">{html.escape(f"{u.name} · {u.role}")}</option>'
        for u in users
    )
