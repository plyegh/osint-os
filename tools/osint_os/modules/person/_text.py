"""Text of a post, a profile or a README, without its markup. Offline.

The markup is hostile: only its first ``MAX_MARKUP`` characters are read, nothing in it is opened or run, and
what comes out is plain text (which may still look like markup: it is escaped where it is shown).
"""

from __future__ import annotations

import contextlib
import re
from datetime import UTC, datetime
from html.parser import HTMLParser
from typing import Any

from ...core.detect import mask_sensitive
from ._common import clip

MAX_MARKUP = 20_000
MAX_LINKS = 10
_BLOCKS = frozenset("p div br li ul ol tr table h1 h2 h3 h4 h5 h6 blockquote pre hr details summary".split())
_SKIP = frozenset(("script", "style"))
_AUTOLINK = re.compile(r"<((?:https?://|mailto:)[^<>\s]{1,1000})>", re.IGNORECASE)
_MD_LINK = re.compile(r"(!?)\[([^\[\]\n]{0,300})\]\(([^()\s]{1,1000})(?: \"[^\"\n]{0,300}\")?\)")
_MD_MARKS = re.compile(r"^ {0,3}#{1,6} |\*\*|^ {0,3}(?:```|~~~)[\w-]{0,30}$", re.MULTILINE)


def cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"


def clean(value: Any, limit: int = MAX_MARKUP, *, mask: bool = True) -> str:
    """At most ``limit`` characters; identity and payment numbers are starred out before the cut. Half a
    character pair ("\\ud800" in JSON) could not be stored."""
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return ""
    text = clip(str(value)[:limit + 500], limit + 500).encode("utf-8", "replace").decode("utf-8")
    return cut((mask_sensitive(text) if mask else text).strip(), limit)


def address(value: Any) -> str:
    """An address from an answer, or "" when it is too long: half of one leads somewhere else."""
    text = clean(value, 2001, mask=False) if isinstance(value, str) else ""
    return text if len(text) <= 2000 and not text.endswith("…") else ""


class _Text(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.links: list[str] = []
        self.skip = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _SKIP:
            self.skip = tag
        elif tag in _BLOCKS:
            self.out.append("\n")
        elif tag in ("a", "img"):
            a = {k: v or "" for k, v in reversed(attrs)}
            if tag == "img":
                self.out.append(a.get("alt", "")[:200])
            # a mention names somebody else, a hashtag is a search
            elif (href := address(a.get("href"))) and len(self.links) < MAX_LINKS \
                    and not {"mention", "hashtag"} & set(a.get("class", "").lower().split()):
                self.links.append(href)

    def handle_endtag(self, tag: str) -> None:
        if tag == self.skip:
            self.skip = ""
        elif tag in _BLOCKS:
            self.out.append("\n")

    def handle_data(self, data: str) -> None:
        if not self.skip:
            self.out.append(data)


def _tidy(text: str, limit: int) -> str:
    lines = (" ".join(clip(x, MAX_MARKUP).split()) for x in text.replace("\r", "\n").split("\n"))
    return cut(mask_sensitive(re.sub(r"\n{3,}", "\n\n", "\n".join(lines))).strip(), limit)


def _parse(markup: str) -> _Text:
    p = _Text()
    with contextlib.suppress(AssertionError, ValueError):       # what was read before the error counts
        p.feed(markup)
        p.close()
    return p


def html_text(value: Any, limit: int) -> tuple[str, list[str]]:
    """The text of a piece of HTML and the addresses it links to, without mentions and hashtags."""
    p = _parse(clean(value))
    return _tidy("".join(p.out), limit), p.links


def markdown_text(content: bytes, limit: int) -> str:
    """The beginning of a README: links as ``text (address)``, pictures as their description."""
    text = _AUTOLINK.sub(r"\1", content[:MAX_MARKUP].decode("utf-8", errors="replace"))
    text = "".join(_parse(text).out)
    for _ in range(2):                  # a badge is a picture inside a link
        text = _MD_LINK.sub(lambda m: m[2] if m[1] else f"{m[2]} ({m[3]})", text)
    return _tidy(_MD_MARKS.sub("", text), limit)


def when(value: Any) -> str | None:
    """A date with time in UTC, or None when it is none."""
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        t = datetime.fromisoformat(value)
        t = t.astimezone(UTC) if t.tzinfo else t.replace(tzinfo=UTC)
    except (ValueError, OverflowError):
        return None
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def count(value: Any) -> int | None:
    ok = isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 10**12
    return value if ok else None
