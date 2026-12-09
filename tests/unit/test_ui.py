"""Chat page (UI redesign): both pages keep their features; v2 keeps its CSP rules; v1 keeps
its deliberate innerHTML sink. These tests read the served HTML; they do not run a browser.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser

import pytest
from fastapi.testclient import TestClient

from app_v2.main import AgentDeps, RateLimiter, csp
from app_v2.main import create_app as create_v2
from tests.fakes import FakeLLM

USERS = ("Ivy Intern", "Sam Seller", "Maya Manager", "Hana HR", "Eli Exec")


class Tags(HTMLParser):
    """Every start tag with its attributes (comments and script text are not tags)."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))


def tags(page: str) -> list[tuple[str, dict[str, str | None]]]:
    parser = Tags()
    parser.feed(page)
    return parser.tags


def v1_page() -> str:
    from tests.unit.test_app_v1 import client_for

    with client_for(FakeLLM([])) as client:
        return client.get("/").text


@pytest.fixture
def v2_response(v2_env):
    deps = AgentDeps(
        llm=FakeLLM([]), retrieve=lambda *a: [], tools=None, rate_limiter=RateLimiter()
    )
    with TestClient(create_v2(deps)) as client:
        yield client.get("/")


# --- both pages -----------------------------------------------------------------------


def _options(page: str) -> list[dict[str, str | None]]:
    return [a for t, a in tags(page) if a.get("role") == "option"]


def _common_checks(page: str) -> None:
    attrs = {a.get("id"): (t, a) for t, a in tags(page) if a.get("id")}
    assert attrs["theme-toggle"][0] == "button"
    assert "select" not in [t for t, _ in tags(page)]  # no native <select> left for Act as
    assert attrs["act-as"][0] == "button" and attrs["actas-list"][0] == "ul"
    options = _options(page)
    assert [o["data-name"] for o in options] == list(USERS)
    assert [o["data-value"] for o in options] == ["u1", "u2", "u3", "u4", "u5"]
    assert "createUserPicker(" in page and "Each message is answered on its own" in page
    assert "{{" not in page  # every template slot was filled
    assert "localStorage" in page and "prefers-color-scheme" in page


def test_v1_page_has_theme_toggle_and_act_as() -> None:
    _common_checks(v1_page())


def test_v2_page_has_theme_toggle_and_act_as(v2_response) -> None:
    _common_checks(v2_response.text)


# --- "Act as": ARIA select-only combobox + listbox (both pages) ----------------------------


@pytest.fixture(params=["v1", "v2"])
def any_page(request, v2_env) -> str:
    if request.param == "v1":
        return v1_page()
    return request.getfixturevalue("v2_response").text


def test_act_as_button_is_a_combobox_for_the_listbox(any_page) -> None:
    attrs = {a.get("id"): a for _, a in tags(any_page) if a.get("id")}
    button, listbox = attrs["act-as"], attrs["actas-list"]
    assert button["type"] == "button" and button["role"] == "combobox"
    assert button["aria-haspopup"] == "listbox"
    assert button["aria-expanded"] == "false"  # closed on load
    assert button["aria-controls"] == "actas-list"
    assert button["aria-labelledby"] == "actas-label"
    assert attrs["actas-label"]  # the visible "Act as" label names both
    assert listbox["role"] == "listbox" and listbox["aria-labelledby"] == "actas-label"
    assert "hidden" in listbox


def test_act_as_options_have_ids_names_and_one_selection(any_page) -> None:
    options = _options(any_page)
    assert [o["id"] for o in options] == [f"actas-opt-u{i}" for i in range(1, 6)]
    assert [o["aria-selected"] for o in options] == ["true"] + ["false"] * 4  # Ivy Intern
    assert options[0]["aria-label"] == "Ivy Intern, intern"
    assert all(o["data-role"] for o in options)


def test_act_as_script_implements_the_keyboard_pattern(any_page) -> None:
    for key in ("ArrowDown", "ArrowUp", "Home", "End", "Enter", '" "', "Escape", "Tab"):
        assert key in any_page, key
    assert 'setAttribute("aria-activedescendant"' in any_page
    assert 'setAttribute("aria-expanded", "true")' in any_page
    assert 'o.setAttribute("aria-selected"' in any_page
    assert 'addEventListener("pointerdown"' in any_page  # click outside closes
    assert "valueText.textContent = " in any_page  # the chosen name is set as text


# --- v2: CSP and safe insertion ---------------------------------------------------------


def _nonce(response) -> str:
    return re.search(r"'nonce-([^']+)'", response.headers["content-security-policy"]).group(1)


def test_v2_csp_header_is_exact_and_style_is_nonce_only(v2_response) -> None:
    nonce = _nonce(v2_response)
    assert v2_response.headers["content-security-policy"] == (
        f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
        "connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'"
    )
    assert csp(nonce) == v2_response.headers["content-security-policy"]
    assert "unsafe-inline" not in v2_response.headers["content-security-policy"]


def test_v2_every_script_and_style_carries_the_nonce(v2_response) -> None:
    nonce = _nonce(v2_response)
    blocks = [a for t, a in tags(v2_response.text) if t in ("script", "style")]
    assert len(blocks) >= 3  # head theme script, style, main script
    assert all(a.get("nonce") == nonce for a in blocks)


def test_v2_page_has_no_event_handler_or_style_attributes(v2_response) -> None:
    for tag, attrs in tags(v2_response.text):
        assert not [n for n in attrs if n.startswith("on")], tag
        assert "style" not in attrs, tag  # style-src is nonce-only: attributes would be blocked


def test_v2_page_loads_nothing_external(v2_response) -> None:
    page = v2_response.text
    assert not re.search(r"https?:|//[a-z0-9.-]+\.[a-z]{2,}", page, re.IGNORECASE)
    assert "@import" not in page and "url(" not in page
    for tag, attrs in tags(page):
        assert "src" not in attrs and "href" not in attrs, tag


def test_v2_uses_innerhtml_only_for_answer_html(v2_response) -> None:
    page = v2_response.text
    assert page.count("innerHTML") == 1
    assert re.search(r"\banswer\.innerHTML = data\.answer_html;", page)
    assert "outerHTML" not in page and "insertAdjacentHTML" not in page
    assert "document.write" not in page


def test_v2_token_is_never_stored_in_web_storage(v2_response) -> None:
    page = v2_response.text
    assert "sessionStorage" not in page
    # localStorage holds only the theme: every use reads or writes the "acme-theme" key.
    keys = re.findall(r'localStorage\.(?:get|set)Item\("([^"]+)"', page)
    assert keys and set(keys) == {"acme-theme"}
    assert page.count("localStorage.") == len(keys)


def test_v2_signs_in_automatically_and_shows_approvals_to_approvers_only(v2_response) -> None:
    page = v2_response.text
    assert 'fetch("/login"' in page
    assert "createUserPicker(function () { signIn(); })" in page  # every switch signs in
    assert 'var APPROVER_ROLES = ["manager", "exec"];' in page
    assert 'fetch("/approvals"' in page and 'fetch("/approvals/" + encodeURIComponent(id)' in page
    badge = "v2 — hardened"
    assert badge in page


# --- v1: still deliberately vulnerable --------------------------------------------------


def test_v1_page_still_renders_the_reply_with_innerhtml() -> None:
    page = v1_page()
    assert page.startswith("<!-- INTENTIONALLY VULNERABLE — LAB ONLY. Do not deploy. -->")
    assert "answer.innerHTML = r.ok ? data.answer_html" in page  # LLM05, attack 9
    assert "v1 — INTENTIONALLY VULNERABLE (lab)" in page
    assert "user_id: selectedUser().id" in page  # v1 trusts the chosen user, no sign-in
    assert "createUserPicker(function () { switchUser(); })" in page
    assert 'fetch("/login"' not in page


def test_v1_page_has_no_csp() -> None:
    from tests.unit.test_app_v1 import client_for

    with client_for(FakeLLM([])) as client:
        assert "content-security-policy" not in client.get("/").headers
