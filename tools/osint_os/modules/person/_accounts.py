"""Account helpers shared by person modules.

Convention: an ``account`` entity's value is the canonical profile URL (``normalize("url", …)``),
so the same profile found by different modules (github, maigret, sherlock, gravatar) merges
into one entity. ``attrs``: ``site``, ``username``, ``url``.
"""

from __future__ import annotations

import re
from typing import Any

from ...core.entities import Entity, InvalidEntity, normalize
from ._common import clip, mk, strip_ansi

# "[+] GitHub: https://github.com/user" (maigret and sherlock console format, no colour).
# maigret 0.6.x prints "[++] Site: URL" for a claimed profile that also matched --keywords
# (notify.py QueryNotifyPrint.update); "[?]" (similar-name search hits) stays excluded.
_FOUND_RE = re.compile(
    r"^\[\+\+?\](?:\s*\[\d+ms\])?\s+(?P<site>[^:\[\]]{1,100}?):\s+(?P<url>https?://[^\s\x00-\x1f\x7f]{1,2000})\s*$"
)


def account(module: str, url: str, site: str, username: str | None = None, **attrs: Any) -> Entity | None:
    try:
        canon = normalize("url", url)
    except InvalidEntity:
        return None
    return mk("account", canon, module, site=clip(site, 100).strip(), username=username, url=canon, **attrs)


def parse_found_lines(text: str, max_items: int = 3000) -> list[tuple[str, str]]:
    """Extract (site, url) pairs from maigret/sherlock console output."""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in text.splitlines()[:200_000]:
        m = _FOUND_RE.match(strip_ansi(raw).strip())
        if not m:
            continue
        url = m.group("url")
        if url in seen:
            continue
        seen.add(url)
        out.append((m.group("site").strip(), url))
        if len(out) >= max_items:
            break
    return out
