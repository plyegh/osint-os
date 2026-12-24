"""person.keyword_links — analyst search links for a free-text keyword (offline, no network).

Builds exact-phrase search links for general search engines plus a few public, no-login
search pages, and lists matching tools from the local catalog. Nothing is fetched: the analyst
decides what to open. Links live in attributes, not ``url`` entities (see ``_links.py``).
"""

from __future__ import annotations

from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, Module
from ._common import mk, opt_int
from ._links import MAX_QUERY, catalog_tools, search_links

#: public search pages that work without an account (opened by the analyst, never fetched)
PUBLIC_SEARCH: dict[str, str] = {
    "wikipedia": "https://en.wikipedia.org/w/index.php?search={q}&fulltext=1",
    "internet_archive": "https://archive.org/search?query={q}",
    "github": "https://github.com/search?q={q}&type=repositories",
    "reddit": "https://www.reddit.com/search/?q={q}",
    "hacker_news": "https://hn.algolia.com/?q={q}",
}


def keyword_query(value: str) -> str:
    v = value.replace('"', " ").strip()[: MAX_QUERY - 2]
    return f'"{v}"' if " " in v else v


class KeywordLinks(Module):
    name = "person.keyword_links"
    title = "Keyword search links"
    title_ko = "키워드 검색 링크"
    description = (
        "Exact-phrase links for Google, Bing, DuckDuckGo, Yandex, Brave, Startpage, Mojeek and "
        "public site searches, plus matching catalog tools. No network."
    )
    description_ko = (
        "Google, Bing, DuckDuckGo, Yandex 등에서 정확한 문구를 찾는 링크와 관련 도구를 보여 "
        "줍니다(네트워크 사용 안 함)."
    )
    category = "person"
    input_types = frozenset({"keyword"})
    output_types = frozenset({"keyword"})
    level = "passive"
    hosts = ()
    timeout = 10.0
    catalog_refs = ()
    volatile_attrs = ("*",)

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        q = keyword_query(entity.value)
        limit = opt_int(ctx, self.name, "catalog_limit", 10, 0, 50)
        upd = mk(
            "keyword",
            entity.value,
            self.name,
            search_links=search_links(q),
            public_search_links=search_links(q, PUBLIC_SEARCH),
            catalog_tools=catalog_tools("keyword", limit) if limit else [],
        )
        if upd is not None:
            yield upd
