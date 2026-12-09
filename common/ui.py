"""Shared helpers for the v1 and v2 chat pages: the stylesheet and the "Act as" options.

Only presentation is shared: the stylesheet and the "Act as" picker (which never inserts
HTML). Each app keeps its own page template and chat script, so v1's deliberately unsafe
rendering can never end up in v2.
"""

from __future__ import annotations

import html
from collections.abc import Iterable
from pathlib import Path

from common.users import User

CSS_PATH = Path(__file__).with_name("ui.css")
PICKER_JS_PATH = Path(__file__).with_name("user_picker.js")
CHECK_ICON = (
    '<svg class="opt-check" viewBox="0 0 24 24" fill="none" stroke="currentColor"'
    ' stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<path d="M5 12.5l4.5 4.5L19 7.5"></path></svg>'
)


def page_template(path: Path) -> str:
    """Read a page template and inline the shared stylesheet and the "Act as" picker script."""
    return (
        path.read_text(encoding="utf-8")
        .replace("{{CSS}}", CSS_PATH.read_text("utf-8"))
        .replace("{{PICKER_JS}}", PICKER_JS_PATH.read_text("utf-8"))
    )


def user_options(users: Iterable[User]) -> str:
    """role="option" items for the "Act as" listbox; the first is selected. All escaped."""
    items = []
    for i, u in enumerate(users):
        uid, name, role = html.escape(u.id), html.escape(u.name), html.escape(u.role)
        items.append(
            f'<li role="option" id="actas-opt-{uid}" data-value="{uid}" data-name="{name}"'
            f' data-role="{role}" aria-label="{name}, {role}"'
            f' aria-selected="{"true" if i == 0 else "false"}">'
            f'<span class="opt-name">{name}</span><span class="role-pill">{role}</span>'
            f"{CHECK_ICON}</li>"
        )
    return "".join(items)
