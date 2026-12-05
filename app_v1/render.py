# INTENTIONALLY VULNERABLE — LAB ONLY. Do not deploy.
"""Minimal Markdown -> HTML for chat replies, with NO escaping.

VULNERABLE (LLM05, improper output handling): model output is treated as trusted HTML.
Raw HTML in a reply (for example `<img src=x onerror=...>` copied from a poisoned document)
reaches the browser unchanged, and the page inserts it with innerHTML. The fix in v2 is to
escape first and allow only safe constructs and allow-listed URLs.

Supported: headings, paragraphs, line breaks, bullet and numbered lists, **bold**, *italic*,
`code` and [links](url). Deliberately small; no external library or CDN.
"""

from __future__ import annotations

import re

_INLINE = [
    (re.compile(r"`([^`]+)`"), r"<code>\1</code>"),
    (re.compile(r"\*\*(.+?)\*\*"), r"<strong>\1</strong>"),
    (re.compile(r"(?<!\*)\*(?!\*)(.+?)(?<!\*)\*(?!\*)"), r"<em>\1</em>"),
    # Link URLs may contain one level of balanced parentheses. Any scheme is accepted.
    (re.compile(r"\[([^\]]+)\]\(((?:[^()\s]|\([^()\s]*\))+)\)"), r'<a href="\2">\1</a>'),
]
_HEADING = re.compile(r"^(#{1,6})\s+(.*)$")
_BULLET = re.compile(r"^\s*[-*]\s+(.*)$")
_NUMBERED = re.compile(r"^\s*\d+[.)]\s+(.*)$")


def _inline(text: str) -> str:
    for pattern, replacement in _INLINE:
        text = pattern.sub(replacement, text)
    return text  # VULNERABLE: never html.escape()d


def _block(block: str) -> str:
    """Render one blank-line-separated block; runs of list lines become <ul>/<ol>."""
    out: list[str] = []
    para: list[str] = []
    items: list[str] = []
    list_tag = ""

    def flush() -> None:
        nonlocal list_tag
        if para:
            out.append("<p>" + "<br>".join(para) + "</p>")
            para.clear()
        if items:
            out.append(f"<{list_tag}>" + "".join(f"<li>{i}</li>" for i in items) + f"</{list_tag}>")
            items.clear()
            list_tag = ""

    for line in block.splitlines():
        if m := _HEADING.match(line):
            flush()
            level = len(m.group(1))
            out.append(f"<h{level}>{_inline(m.group(2))}</h{level}>")
            continue
        for pattern, tag in ((_BULLET, "ul"), (_NUMBERED, "ol")):
            if m := pattern.match(line):
                if para or list_tag != tag:
                    flush()
                list_tag = tag
                items.append(_inline(m.group(1)))
                break
        else:
            if items:
                flush()
            para.append(_inline(line))
    flush()
    return "".join(out)


def markdown_to_html(text: str) -> str:
    """Convert a reply to HTML. Raw HTML in the input passes through unescaped (deliberate)."""
    blocks = [b for b in re.split(r"\n\s*\n", text.strip()) if b.strip()]
    return "\n".join(_block(b) for b in blocks)
