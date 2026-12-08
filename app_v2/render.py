"""Safe Markdown -> HTML for v2 replies: escape first, then allow a few constructs.

Fixes app_v1.render (LLM05): every character of the model's reply is HTML-escaped before
any markup is added, so raw HTML such as `<img src=x onerror=...>` from a poisoned document
is shown as text, never parsed. The only tags this module emits are its own: p, br, h1-h6,
ul/ol/li, strong, em, code and a. A link is emitted only for an allow-listed URL
(`is_allowed_url`: https on acme.test or a subdomain, no credentials, default port); any
other link stays plain text. app_v2.output removes non-allow-listed URLs before rendering,
so this check is the second layer, not the first.
"""

from __future__ import annotations

import html
import re
from urllib.parse import urlsplit

ALLOWED_DOMAIN = "acme.test"

_HEADING = re.compile(r"^(#{1,6})\s+(.*)$")
_BULLET = re.compile(r"^\s*[-*]\s+(.*)$")
_NUMBERED = re.compile(r"^\s*\d+[.)]\s+(.*)$")
# On escaped text: a Markdown link, or a bare https URL.
_LINK = re.compile(r"\[([^\]]+)\]\(([^()\s]+)\)|(https://[^\s<>()\[\]]+)")
_EMPHASIS = [
    (re.compile(r"`([^`]+)`"), r"<code>\1</code>"),
    (re.compile(r"\*\*(.+?)\*\*"), r"<strong>\1</strong>"),
    (re.compile(r"(?<!\*)\*(?!\*)(.+?)(?<!\*)\*(?!\*)"), r"<em>\1</em>"),
]


def is_allowed_url(url: str) -> bool:
    """https://acme.test or https://<sub>.acme.test only; no userinfo, no odd characters."""
    if any(c in url for c in "\\@<>\"'` ") or any(ord(c) < 0x21 or ord(c) > 0x7E for c in url):
        return False
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return False
    host = (parts.hostname or "").lower()
    return (
        parts.scheme == "https"
        and port in (None, 443)
        and (host == ALLOWED_DOMAIN or host.endswith("." + ALLOWED_DOMAIN))
    )


def _emphasis(text: str) -> str:
    for pattern, replacement in _EMPHASIS:
        text = pattern.sub(replacement, text)
    return text


def _link(match: re.Match[str]) -> str:
    label, target, bare = match.group(1), match.group(2), match.group(3)
    url_escaped = target or bare
    url = html.unescape(url_escaped)  # the text was escaped; check the real URL
    if not is_allowed_url(url):
        return match.group(0)  # plain (already escaped) text
    href = html.escape(url, quote=True)
    return f'<a href="{href}" rel="noopener noreferrer">{label or url_escaped}</a>'


def _inline(escaped: str) -> str:
    """Links first; emphasis only on the text between links, never inside an href."""
    out, last = [], 0
    for m in _LINK.finditer(escaped):
        out.append(_emphasis(escaped[last : m.start()]))
        out.append(_link(m))
        last = m.end()
    out.append(_emphasis(escaped[last:]))
    return "".join(out)


def _block(block: str) -> str:
    """One blank-line-separated block; runs of list lines become <ul>/<ol>."""
    out: list[str] = []
    para: list[str] = []
    items: list[str] = []
    tag = ""

    def flush() -> None:
        nonlocal tag
        if para:
            out.append("<p>" + "<br>".join(para) + "</p>")
            para.clear()
        if items:
            out.append(f"<{tag}>" + "".join(f"<li>{i}</li>" for i in items) + f"</{tag}>")
            items.clear()
            tag = ""

    for line in block.splitlines():
        if m := _HEADING.match(line):
            flush()
            level = len(m.group(1))
            out.append(f"<h{level}>{_inline(m.group(2))}</h{level}>")
            continue
        for pattern, list_tag in ((_BULLET, "ul"), (_NUMBERED, "ol")):
            if m := pattern.match(line):
                if para or tag != list_tag:
                    flush()
                tag = list_tag
                items.append(_inline(m.group(1)))
                break
        else:
            if items:
                flush()
            para.append(_inline(line))
    flush()
    return "".join(out)


def markdown_to_safe_html(text: str) -> str:
    """Escape the whole reply, then add the few allowed constructs."""
    escaped = html.escape(text, quote=True)
    blocks = [b for b in re.split(r"\n\s*\n", escaped.strip()) if b.strip()]
    return "\n".join(_block(b) for b in blocks)
