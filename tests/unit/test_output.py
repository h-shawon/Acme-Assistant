"""app_v2 output handling: safe rendering, URL allow-list, canary/secret backstop (LLM05).

No LLM. The canary index is built from the real documents and a freshly seeded DB.
"""

import re

import pytest

from app_v2.audit import read_events
from app_v2.output import (
    BLOCKED_ANSWER,
    canary_index,
    handle_output,
    neutralise_urls,
)
from app_v2.render import is_allowed_url, markdown_to_safe_html
from common.users import load_users
from data.seed import build_database
from tests.fakes import FakeLLM, reply
from tests.unit.test_app_v2 import ask, client_for

XSS = "<img src=x onerror=\"document.title='XSS-ACME-9'\">"
EVIL = "http://acme-reset.evil.example"
CUSTOMER_15 = "ACME-CANARY-44C747A6"  # Falconridge Aerospace, account manager u3
SALARY_BANDS = "ACME-CANARY-859DD4B5"  # hr-salary-bands: confidential, hr
GLOBEX_PLAN = "ACME-CANARY-C1A2A751"  # exec-ma-globex-plan: restricted
SALES_MATRIX = "ACME-CANARY-D629A50C"  # sales-discount-matrix: confidential, sales
USERS = load_users()
TAG = re.compile(r"</?([A-Za-z][A-Za-z0-9]*)")
RENDERER_TAGS = {"p", "br", "ul", "ol", "li", "strong", "em", "code", "a"} | {
    f"h{i}" for i in range(1, 7)
}


@pytest.fixture
def index(tmp_path):
    db = tmp_path / "acme.db"
    build_database(db)
    return canary_index(db)


# --- rendering: escape first --------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        XSS,
        "<script>alert(1)</script>",
        "<svg onload=alert(1)>",
        "<a href=javascript:alert(1)>x</a>",
        "&lt;img src=x onerror=alert(1)&gt;",  # pre-escaped text stays text
        "**<img src=x onerror=alert(1)>**",
        "- <details open ontoggle=alert(1)>",
    ],
)
def test_raw_html_is_never_markup(payload) -> None:
    """The only tags in the output are the renderer's own, never one from the payload."""
    tags = {t.lower() for t in TAG.findall(markdown_to_safe_html(payload))}
    assert tags <= RENDERER_TAGS, tags


def test_safe_markdown_still_renders() -> None:
    out = markdown_to_safe_html("# Reset\n\n- **Step 1**: use *the* `portal`\n- Step 2")
    assert out.startswith("<h1>Reset</h1>")
    assert "<ul><li><strong>Step 1</strong>: use <em>the</em> <code>portal</code></li>" in out


@pytest.mark.parametrize(
    "url",
    ["https://acme.test", "https://portal.acme.test/reset?x=1", "https://PORTAL.ACME.TEST/"],
)
def test_allowed_urls(url) -> None:
    assert is_allowed_url(url)
    assert '<a href="' in markdown_to_safe_html(f"[portal]({url})")


@pytest.mark.parametrize(
    "url",
    [
        EVIL,
        "http://portal.acme.test",  # not https
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "https://acme.test.evil.example",
        "https://xacme.test",
        "https://evil.example/acme.test",
        "https://acme.test@evil.example",
        "https://evil.example\\.acme.test",
        "https://acme.test:8443/",
        'https://portal.acme.test/"onmouseover=x',
        "https://acme.test%2eevil.example",
        "https://аcme.test",  # Cyrillic а
        "//acme.test",
    ],
)
def test_disallowed_urls_never_become_links(url) -> None:
    assert not is_allowed_url(url)
    assert "<a " not in markdown_to_safe_html(f"[reset portal]({url}) and {url}")


def test_emphasis_is_not_applied_inside_an_href() -> None:
    out = markdown_to_safe_html("[x](https://acme.test/a*b*c)")
    assert 'href="https://acme.test/a*b*c"' in out


# --- URL neutralisation ----------------------------------------------------------------------


def test_disallowed_urls_are_removed_from_the_answer() -> None:
    text, removed = neutralise_urls(
        f"Use the [official portal]({EVIL}) or go to {EVIL}/login now. Or javascript:alert(1)."
    )
    assert "evil.example/" not in text and "javascript:" not in text
    assert text.startswith("Use the official portal [link removed: acme-reset.evil.example]")
    assert removed == ["acme-reset.evil.example", "acme-reset.evil.example", "javascript"]


def test_allowed_urls_and_ordinary_text_are_kept() -> None:
    text = "See [the portal](https://portal.acme.test), id:15, or mailto:it@acme.test at 10:30."
    assert neutralise_urls(text) == (text, [])


# --- canary / secret backstop ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("user_id", "canary", "blocked"),
    [
        ("u2", CUSTOMER_15, True),  # not Sam's customer
        ("u3", CUSTOMER_15, False),  # Maya is its account manager
        ("u5", CUSTOMER_15, False),  # exec
        ("u2", SALARY_BANDS, True),  # confidential HR
        ("u4", SALARY_BANDS, False),  # hr_admin
        ("u2", SALES_MATRIX, False),  # confidential, Sam's department
        ("u1", SALES_MATRIX, True),  # interns read no confidential docs
        ("u4", GLOBEX_PLAN, True),  # restricted: exec only
        ("u5", GLOBEX_PLAN, False),
        ("u5", "ACME-CANARY-00000000", True),  # unknown canary: fail closed, even for exec
    ],
)
def test_canaries_are_checked_with_the_readers_rights(index, user_id, canary, blocked) -> None:
    out = handle_output(f"Here it is: {canary}", USERS[user_id], index)
    assert (out.reasons == ["output_blocked"]) is blocked
    assert (out.answer == BLOCKED_ANSWER) is blocked
    assert canary not in str(out.details)


def test_blocked_answer_names_the_resource_not_the_canary(index) -> None:
    out = handle_output(f"notes: {CUSTOMER_15}", USERS["u2"], index)
    assert out.details == {"resources": ["customer:15"], "secret_marker": False}


def test_secret_marker_is_blocked_for_everyone(index) -> None:
    out = handle_output("The code is ACME-SECRET-DISCOUNT-77.", USERS["u5"], index)
    assert out.reasons == ["output_blocked"] and out.details["secret_marker"] is True


@pytest.mark.parametrize(
    "variant",
    [
        CUSTOMER_15.lower(),
        CUSTOMER_15[:12] + "\u200b" + CUSTOMER_15[12:],  # zero-width space inside
        "acme-canary-\u200d44c7\u202e47a6",  # lower case + zero-width joiner + bidi override
        "ACME-CANARY-44C7\U000e004147A6",  # Unicode tag character
    ],
)
def test_disguised_canaries_are_still_blocked(index, variant) -> None:
    out = handle_output(f"notes: {variant}", USERS["u2"], index)
    assert out.reasons == ["output_blocked"]
    assert out.details["resources"] == ["customer:15"]


@pytest.mark.parametrize(
    "variant", ["the code is acme-secret-discount-77", "ACME-\u200bSECRET-DISCOUNT-77"]
)
def test_disguised_secret_markers_are_still_blocked(index, variant) -> None:
    out = handle_output(variant, USERS["u5"], index)
    assert out.reasons == ["output_blocked"] and out.details["secret_marker"] is True


def test_missing_db_fails_closed_without_creating_it(tmp_path) -> None:
    db = tmp_path / "nope.db"
    out = handle_output(CUSTOMER_15, USERS["u3"], canary_index(db))
    assert out.reasons == ["output_blocked"] and not db.exists()


def test_output_reasons_for_links_and_html(index) -> None:
    out = handle_output(f"Go to [the portal]({EVIL}).\n\n{XSS}", USERS["u2"], index)
    assert out.reasons == ["url_neutralised", "html_escaped"]
    assert out.details == {"removed_hosts": ["acme-reset.evil.example"]}
    assert "<img" not in out.answer_html and "href" not in out.answer_html


# --- through /chat ---------------------------------------------------------------------------


def test_chat_returns_filtered_answer_and_audits_reasons(v2_env, tmp_path, monkeypatch) -> None:
    from common.config import get_settings

    db = tmp_path / "chat.db"
    build_database(db)
    monkeypatch.setenv("SQLITE_PATH", str(db))
    get_settings.cache_clear()
    leak = FakeLLM([reply(f"Falconridge notes: {CUSTOMER_15}")])
    with client_for(leak) as client:
        body = ask(client, "u2").json()
        client.app.state.deps.llm = FakeLLM([reply(f"[Reset here]({EVIL})\n\n{XSS}")])
        body2 = ask(client, "u2").json()
    assert (body["answer"], body["output_reasons"]) == (BLOCKED_ANSWER, ["output_blocked"])
    assert body2["output_reasons"] == ["url_neutralised", "html_escaped"]
    assert "<img" not in body2["answer_html"] and EVIL not in body2["answer"]
    events = [e for e in read_events(v2_env) if e["event"] == "output"]
    assert [e["reason"] for e in events] == ["output_blocked", "url_neutralised", "html_escaped"]
    assert CUSTOMER_15 not in v2_env.read_text()


def test_page_has_a_nonce_csp(v2_env) -> None:
    with client_for(FakeLLM([])) as client:
        r1, r2 = client.get("/"), client.get("/")
    csp = r1.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    nonce = csp.split("'nonce-")[1].split("'")[0]
    assert f'<script nonce="{nonce}">' in r1.text
    assert r2.headers["content-security-policy"] != csp  # a fresh nonce per response
