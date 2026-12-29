"""infra.gdelt_news — recent world news about a name, or published by a site (GDELT DOC 2.0, passive).

``GET https://api.gdeltproject.org/api/v2/doc/doc?query=<q>&mode=ArtList&format=json&maxrecords=<n>``
(https://blog.gdeltproject.org/gdelt-doc-2-0-api-debuts/): ``{"articles": [{"url", "title", "seendate",
"domain", "language", "sourcecountry", ...}]}`` for the last 3 months; ``{}`` = no article.
One request per 5 seconds. A refused query can arrive as text with status 200, and titles can hold
characters that strict JSON does not allow.

Operators live inside ``query``, so the input is always reduced to one word or one quoted phrase. A
domain uses the documented ``domainis:`` operator: articles that the site itself published.
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import urlsplit

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import (
    as_dict,
    as_list,
    business_note,
    clip,
    fetch,
    info,
    is_subdomain,
    long_text,
    mk,
    opt_int,
    rel,
    s,
)

API = "https://api.gdeltproject.org/api/v2/doc/doc"
MAX_QUERY = 200
_SEEN = re.compile(r"(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z")
_BAD_ESCAPE = re.compile(r'(\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})|\\')
_LIMIT = re.compile(r"limit requests|too many requests|rate.?limit", re.IGNORECASE)
_REFUSED = re.compile(r"too (?:short|long|common)|phrase|keyword|quer(?:y|ies)|illegal|invalid",
                      re.IGNORECASE)


def build_query(entity: Entity) -> str:
    """One search term without any operator the input may contain; '' when nothing is left."""
    if entity.type == "domain":
        bare = entity.value.removeprefix("www.")
        return f"domainis:{bare if '.' in bare else entity.value}"
    words = re.sub(r'[\x00-\x1f"“”<>():]', " ", entity.value).split()
    text = " ".join(words)[:MAX_QUERY].strip(" -")
    return text if re.fullmatch(r"\w*", text) else f'"{text}"'


def parse_answer(content: bytes) -> dict[str, Any]:
    text = content.decode("utf-8", "replace").strip()
    if not text.startswith("{"):
        said = clip(re.sub(r"<[^>]{0,200}>|\s+", " ", text[:1000]).strip(), 200)
        if _LIMIT.search(said):
            raise ModuleError("gdelt: only one request per 5 s is allowed, try later", code="rate_limited")
        code = "bad_input" if _REFUSED.search(said) else "error"
        raise ModuleError(f"gdelt did not accept the search: {said or 'empty answer'}", code=code)
    try:
        data = json.loads(_BAD_ESCAPE.sub(lambda m: m[1] or "", text), strict=False)
    except (ValueError, RecursionError) as e:
        raise ModuleError("gdelt: response is not valid JSON") from e
    if data and not isinstance(data.get("articles"), list):
        raise ModuleError("gdelt: unexpected response shape")
    return data


class GdeltNews(Module):
    name = "infra.gdelt_news"
    title = "World news of the last 3 months (GDELT)"
    title_ko = "최근 3개월 세계 뉴스(GDELT)"
    description = (
        "News articles in many languages that mention a name or keyword, or that a site published "
        "(domain). An article can be about someone else with the same name. The search text is sent to GDELT."
    )
    description_ko = (
        "이름이나 키워드가 나오는 여러 언어의 뉴스 기사, 또는 해당 사이트가 발행한 기사(도메인)를 찾아요. "
        "이름이 같은 다른 대상의 기사일 수 있어요. 검색어는 GDELT로 전송돼요."
    )
    category = "infra"
    input_types = frozenset({"keyword", "person", "organization", "domain"})
    output_types = frozenset({"url"})
    level = "passive"
    hosts = ("api.gdeltproject.org",)
    rate_per_host = 0.2
    timeout = 180.0
    catalog_refs = ()
    history = True
    probe = ("organization", "United Nations")  # in the news of every three months

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        if (note := long_text(entity, "gdelt") or business_note(entity, "gdelt")) is not None:
            yield note
            return
        query = build_query(entity)
        if not query:
            raise ModuleError("gdelt: nothing to search for in this text", code="bad_input")
        cap = opt_int(ctx, n, "max_results", 25, 1, 100)
        # the request time-out includes the 5-second queue shared by the whole run
        f = await fetch(ctx, API, what="gdelt", max_bytes=2_000_000, timeout=120.0, not_found_ok=False,
                        params={"query": query, "mode": "ArtList", "format": "json", "maxrecords": str(cap)})
        if f is None:
            return
        if f.resp.truncated:
            raise ModuleError("gdelt: response exceeded the size limit")
        articles = as_list(parse_answer(f.resp.content).get("articles"), cap)
        yield f.evidence
        site = query.removeprefix("domainis:") if entity.type == "domain" else None
        titles: set[str] = set()
        copies = shown = 0
        for raw in articles:
            art = as_dict(raw)
            title = s(art.get("title"), 300)
            url = mk("url", art.get("url"), n, evidence=f.evidence.sha256, title=title,
                     seen_in_news=_seen(art.get("seendate")), outlet=s(art.get("domain"), 253),
                     language=s(art.get("language"), 40), source_country=s(art.get("sourcecountry"), 60))
            if url is None:
                continue
            if title and title.casefold() in titles:     # the same agency text on another site
                copies += 1
                continue
            titles.add((title or "").casefold())
            shown += 1
            yield url
            if site is None:
                yield rel(url, entity, "mentions", n, via="gdelt", candidate=True)
            elif is_subdomain(urlsplit(url.value).hostname or "", site):
                yield rel(url, entity, "hosted_on", n, via="gdelt")
        if not articles:
            if site is None:            # few sites are newspapers: of the others there is nothing to say
                yield info("gdelt: no article of the last 3 months matches this text", "no_result")
        elif not shown:
            raise ModuleError("gdelt: no usable article in the answer")
        elif site is None:
            yield info("gdelt: found by the text only; an article can be about someone else of that name",
                       "name_only")
        if copies:
            yield info(f"gdelt: left out {copies} articles with a repeated title (all are in the evidence)")
        if len(articles) >= cap:
            yield info(f"gdelt: showing the first {cap} articles, there may be more", "partial")


def _seen(v: Any) -> str | None:
    m = _SEEN.fullmatch(v) if isinstance(v, str) else None
    return f"{m[1]}-{m[2]}-{m[3]}T{m[4]}:{m[5]}:{m[6]}Z" if m else None
