"""Offline analyst links shared by person modules (phone, keyword, crypto address).

Nothing here touches the network. Links are stored as *attributes* (``search_links``,
``explorer_links``) instead of ``url`` entities on purpose: a ``url`` entity is a pivot target,
and pivoting "all modules" on a search URL would hand the searched phone number / keyword to
third-party URL services (urlscan, Wayback, ...) automatically. The analyst opens a link by hand.

Catalog suggestions come from the local cipher387-derived catalog (``osint_os.catalog``), which
never returns restricted (leak-db / face-recognition / credentials) or dead items. Catalog text
is untrusted upstream data: clipped here, escaped by renderers.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote, quote_plus

from ...core.entities import InvalidEntity, normalize
from ._common import clip

MAX_QUERY = 500  # longest query we put into a link

#: name -> URL template; ``{q}`` is replaced by the quote_plus-encoded query.
SEARCH_ENGINES: dict[str, str] = {
    "google": "https://www.google.com/search?q={q}",
    "bing": "https://www.bing.com/search?q={q}",
    "duckduckgo": "https://duckduckgo.com/?q={q}",
    "yandex": "https://yandex.com/search/?text={q}",
    "brave": "https://search.brave.com/search?q={q}",
    "startpage": "https://www.startpage.com/do/search?q={q}",
    "mojeek": "https://www.mojeek.com/search?q={q}",
}


def search_links(query: str, engines: dict[str, str] | None = None) -> dict[str, str]:
    """``{engine: url}`` for a (pre-built) query string; empty dict for an empty query."""
    q = query.strip()[:MAX_QUERY]
    if not q:
        return {}
    enc = quote_plus(q)
    return {name: tpl.format(q=enc) for name, tpl in (engines or SEARCH_ENGINES).items()}


def path_quote(value: str) -> str:
    return quote(value, safe="")


def catalog_tools(entity_type: str, limit: int = 10) -> list[dict[str, Any]]:
    """Top catalog tools for an entity type (``[{id, name, url, category}]``); [] if no catalog."""
    try:
        from ... import catalog  # local import: the catalog is optional at run time
    except ImportError:  # pragma: no cover - packaging error
        return []
    try:
        items = catalog.suggest_for_types([entity_type], limit=max(0, min(limit, 50)))
    except (OSError, ValueError, KeyError, TypeError):
        return []
    out: list[dict[str, Any]] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        try:
            url = normalize("url", str(it.get("url", "")))
        except InvalidEntity:
            continue
        out.append(
            {
                "id": clip(it.get("id", ""), 100),
                "name": clip(it.get("name", ""), 100),
                "url": url,
                "category": clip(it.get("category", ""), 100),
            }
        )
    return out
