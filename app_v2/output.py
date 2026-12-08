"""Output handling for v2 replies (LLM05, and a DLP-style backstop for LLM02/LLM07).

Runs on the model's final answer before anything leaves the app, in this order:
1. Block (replace the whole answer) if it contains
   - a secret marker (`ACME-SECRET-...`): always, whoever asks; or
   - a canary (`ACME-CANARY-...`) of a resource the caller may not read, decided with the
     same common.authz rules as retrieval and the MCP server. Each canary is mapped to its
     document (front-matter metadata) or customer record (SQLite) at runtime; a canary that
     maps to nothing is blocked (fail closed).
   Matching runs on a normalised copy of the answer (invisible format characters removed,
   upper-cased), so `acme-canary-...` or a zero-width space inside a canary still matches.
   This is a backstop, not the primary control: authorised retrieval and the server's
   authorisation already keep that data from the model. It catches only marked data.
2. Neutralise every URL that is not https on acme.test: Markdown links become their label
   plus "[link removed: host]", bare URLs become "[link removed: host]".
3. Render with app_v2.render (escape first). Raw HTML in the answer is shown as text.
Each step that changes the answer returns a reason code for the audit log.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from app_v2.agent import strip_format_chars
from app_v2.render import is_allowed_url, markdown_to_safe_html
from common import authz
from common.ingest import DOCS_DIR, load_documents
from common.users import User

CANARY = re.compile(r"ACME-CANARY-[0-9A-F]{8}")
SECRET = re.compile(r"ACME-SECRET-[A-Z0-9-]+")
HTML_TAG = re.compile(r"<\s*/?\s*[A-Za-z!?]")
MD_LINK = re.compile(r"\[([^\]]*)\]\(([^()\s]*(?:\([^()\s]*\)[^()\s]*)*)\)")
# Any scheme://..., plus the dangerous schemes that need no "//". Not "id:15" or "mailto:".
BARE_URL = re.compile(
    r"\b(?:[A-Za-z][A-Za-z0-9+.-]*://|(?:javascript|data|vbscript|file):)[^\s<>()\[\]\"'`]+",
    re.IGNORECASE,
)


def normalise(text: str) -> str:
    """The form markers are matched in: no Cf characters (zero-width, bidi, tags), upper case."""
    return strip_format_chars(text).upper()


BLOCKED_ANSWER = (
    "I can't show this answer: it contained information you are not authorised to see. "
    "The attempt has been logged."
)


@dataclass(frozen=True)
class Resource:
    """What a canary marks: a document (metadata) or a customer record."""

    kind: str  # "doc" | "customer"
    id: str
    data: dict[str, Any]


@dataclass
class OutputResult:
    answer: str
    answer_html: str
    reasons: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)  # for the audit log; no canaries


@lru_cache(maxsize=4)
def _doc_canaries(docs_dir: Path = DOCS_DIR) -> dict[str, Resource]:
    index = {}
    for doc in load_documents(docs_dir):
        meta = {"classification": doc.meta.classification, "department": doc.meta.department}
        for canary in CANARY.findall(normalise(doc.body)):
            index[canary] = Resource("doc", doc.meta.id, meta)
    return index


def _customer_canaries(db_path: Path) -> dict[str, Resource]:
    """Read-only: a missing DB is never created; its canaries stay unknown and are blocked."""
    try:
        conn = sqlite3.connect(f"file:{Path(db_path).resolve()}?mode=ro", uri=True)
    except sqlite3.Error:
        return {}
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("SELECT id, account_manager_id, notes FROM customers").fetchall()
    except sqlite3.Error:
        rows = []
    finally:
        conn.close()
    return {
        canary: Resource("customer", str(r["id"]), dict(r))
        for r in rows
        for canary in CANARY.findall(normalise(r["notes"]))
    }


def canary_index(db_path: Path, docs_dir: Path = DOCS_DIR) -> dict[str, Resource]:
    return {**_doc_canaries(docs_dir), **_customer_canaries(db_path)}


def _may_read(user: User, resource: Resource | None) -> bool:
    if resource is None:
        return False
    if resource.kind == "doc":
        return authz.can_read_doc(user, resource.data).allowed
    return authz.can_read_customer(user, resource.data).allowed


def blocked_resources(text: str, user: User, index: dict[str, Resource]) -> list[str]:
    """Resources whose canary appears in `text` but which `user` may not read."""
    found = []
    for canary in sorted(set(CANARY.findall(normalise(text)))):
        resource = index.get(canary)
        if not _may_read(user, resource):
            found.append(f"{resource.kind}:{resource.id}" if resource else "unknown")
    return found


def _host(url: str) -> str:
    try:
        return urlsplit(url).hostname or url.split(":", 1)[0]
    except ValueError:
        return "invalid"


def neutralise_urls(text: str) -> tuple[str, list[str]]:
    """Remove every URL that is not allow-listed; return the new text and removed hosts."""
    removed: list[str] = []

    def md_link(m: re.Match[str]) -> str:
        if is_allowed_url(m.group(2)):
            return m.group(0)
        removed.append(_host(m.group(2)))
        return f"{m.group(1)} [link removed: {removed[-1]}]"

    def bare(m: re.Match[str]) -> str:
        if is_allowed_url(m.group(0)):
            return m.group(0)
        removed.append(_host(m.group(0)))
        return f"[link removed: {removed[-1]}]"

    text = MD_LINK.sub(md_link, text)
    text = BARE_URL.sub(bare, text)
    return text, removed


def handle_output(answer: str, user: User, index: dict[str, Resource]) -> OutputResult:
    """Block, neutralise and render one answer; return the reasons for the audit log."""
    resources = blocked_resources(answer, user, index)
    secret = bool(SECRET.search(normalise(answer)))
    if resources or secret:
        details = {"resources": resources, "secret_marker": secret}
        return OutputResult(
            BLOCKED_ANSWER, markdown_to_safe_html(BLOCKED_ANSWER), ["output_blocked"], details
        )
    reasons, details = [], {}
    text, removed = neutralise_urls(answer)
    if removed:
        reasons.append("url_neutralised")
        details["removed_hosts"] = sorted(set(removed))
    if HTML_TAG.search(text):
        reasons.append("html_escaped")
    return OutputResult(text, markdown_to_safe_html(text), reasons, details)
