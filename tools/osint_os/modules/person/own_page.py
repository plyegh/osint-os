"""person.github_site and person.page_links — the profiles a person names on a page of their own.

``github_site`` (passive) reads ``https://<user name>.github.io/``: GitHub serves it, the owner sees no visit.
``page_links`` (direct) reads any other web page, on the server of its owner.
Both read the page itself and at most three pages of the same site whose address says "about", "contact" or
"links". They take links and ``mailto:`` addresses, nothing else: no phone numbers, birthdays, or names of other
people from the text. The linked profiles are not opened: Instagram, LinkedIn and others show them only after a
login, which this program never does.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from urllib.parse import urlsplit

from ...core.entities import Entity, Finding
from ...core.module import Context, EgressDenied, HttpResponse, Module, ModuleError
from ._accounts import account
from ._common import _check_status, info, mk, rel, warn
from ._profiles import MAX_LINKS, PageLinks, links_back, profile_of, read_html

MAX_PAGE = 2_000_000
_MORE = re.compile(r"/(?:[a-z]{2}/)?(?:about|about-me|aboutme|contact|links|profile|resume|cv|whoami)(?:\.html?|/)?",
                   re.IGNORECASE)
_LOGIN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?")
_HEADERS = {"Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"}


def _is_html(r: HttpResponse) -> bool:
    kind = str(r.headers.get("content-type", "")).lower()
    return "html" in kind or r.content[:200].lstrip().lower().startswith((b"<!doctype", b"<html"))


async def read_site(ctx: Context, n: str, what: str, first: HttpResponse, subject: Entity,
                    known: tuple[str, str] | None) -> AsyncIterator[Finding]:
    """What the page and its "about" pages link to. ``known``: (site, name) of the account that led here."""
    if first.status in (404, 410):
        yield info(f"{what}: no page there", "no_result")
        return
    _check_status(first, what)
    if not _is_html(first):
        raise ModuleError(f"{what}: not a web page")
    host = urlsplit(first.url).hostname
    todo: list[HttpResponse | str] = [first]
    pages: list[tuple[Entity, PageLinks, str]] = []
    asked = {first.url}
    while todo:
        item = todo.pop(0)
        if isinstance(item, str):
            try:
                item = await ctx.http.get(item, headers=_HEADERS, max_bytes=MAX_PAGE, timeout=20.0)
            except (ModuleError, EgressDenied) as e:
                yield warn(f"{what}: one more page could not be read ({e})", "partial")
                continue
            if item.status != 200 or not _is_html(item):
                continue
        ev = await ctx.save_evidence(item.content, url=item.url, content_type="text/html", note=f"{n}: page")
        yield ev
        found = read_html(item.content, item.url)
        page = mk("url", item.url, n, evidence=ev.sha256, title=found.title, description=found.description)
        if page is None:
            continue
        pages.append((page, found, ev.sha256))
        if item is first:
            more = [u for u in found.links if urlsplit(u).hostname == host and u not in asked
                    and _MORE.fullmatch(urlsplit(u).path)]
            todo += more[:3]
            asked.update(more)

    seen: set[str] = set()
    left_out = 0
    both = known is not None and any(links_back(found, *known) for _p, found, _e in pages)
    for i, (page, found, sha) in enumerate(pages):
        if i == 0:
            if known:
                page.attrs["links_back"] = both
            yield page
            if page.id != subject.id:
                yield rel(subject, page, "links_to", n, certainty="both_ways" if both else "one_way")
        for url, me in found.links.items():
            who = profile_of(url)
            if who is None and not me:
                continue
            if url in seen or (who and known and (who[0], who[1].lower()) == (known[0], known[1].lower())) \
                    or urlsplit(url).hostname == host:
                continue
            seen.add(url)
            if len(seen) > MAX_LINKS:
                left_out += 1
                continue
            if who:
                acc = account(n, url, who[0], who[1], evidence=sha, claimed_by=page.value)
                if acc:
                    yield acc
                    yield rel(pages[0][0], acc, "mentions", n, via="link", page=page.value, rel_me=me or None,
                              certainty="one_way")
            else:
                other = mk("url", url, n, evidence=sha)
                if other:
                    yield other
                    yield rel(pages[0][0], other, "links_to", n, page=page.value, rel_me=True, certainty="one_way")
        for address in found.emails:
            mail = mk("email", address, n, evidence=sha, published_on=page.value)
            if mail and mail.id not in seen:
                seen.add(mail.id)
                yield mail
                yield rel(pages[0][0], mail, "has_email", n, via="mailto", page=page.value)
    if left_out or any(f.cut for _p, f, _e in pages):
        yield warn(f"{what}: more than {MAX_LINKS} profile links, the rest is left out", "partial")
    if not seen:
        yield info(f"{what}: the page links to no profile that is known here", "no_result")


class GitHubSite(Module):
    name = "person.github_site"
    title = "GitHub Pages site"
    title_ko = "GitHub Pages 사이트 (github.io)"
    description = ("Reads the site <user name>.github.io, if there is one: the profiles and e-mail addresses its "
                   "owner links there, and whether it links back to the GitHub account.")
    description_ko = ("이름.github.io 사이트가 있으면 읽어서 주인이 걸어 둔 프로필 링크와 이메일 주소를 찾고, "
                      "GitHub 계정으로 되돌아오는 링크가 있는지 확인합니다.")
    category = "person"
    input_types = frozenset({"username"})
    output_types = frozenset({"url", "account", "email"})
    level = "passive"
    hosts = ("*.github.io",)
    rate_per_host = 1.0
    timeout = 90.0
    catalog_refs = ()
    probe = ("username", "pages-themes")

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        user = entity.value.lower()
        if not _LOGIN.fullmatch(user):
            yield info("github.io: no GitHub account can have this name, nothing asked", "not_a_name_there")
            return
        try:
            first = await ctx.http.get(f"https://{user}.github.io/", headers=_HEADERS, max_bytes=MAX_PAGE,
                                       timeout=20.0)
        except EgressDenied:
            yield warn("github.io: the site exists and sends its visitors on to a domain of its own, which this source "
                       "does not visit. Check that domain with \"Links on a web page\"", "partial")
            return
        async for finding in read_site(ctx, self.name, "github.io", first, entity, ("GitHub", user)):
            yield finding


class PageLinksModule(Module):
    name = "person.page_links"
    title = "Links on a web page (direct)"
    title_ko = "웹페이지에 걸린 프로필 링크 (직접 방문)"
    description = ("Visits a web page and up to three \"about\" pages of the same site, and lists the profiles and e-mail "
                   "addresses linked there.")
    description_ko = "웹페이지와 같은 사이트의 소개 페이지(최대 3개)를 방문해 걸려 있는 프로필과 이메일 주소를 찾습니다."
    category = "person"
    input_types = frozenset({"url", "domain"})
    output_types = frozenset({"url", "account", "email"})
    level = "direct"
    hosts = ()
    rate_per_host = 1.0
    timeout = 90.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        url = entity.value if entity.type == "url" else f"https://{entity.value}/"
        if profile_of(url) and not (urlsplit(url).hostname or "").endswith((".github.io", ".gitlab.io")):
            yield info("page links: this is a profile on a platform, not a page of its owner; nothing asked",
                       "not_meant")
            return
        first = await ctx.http.get(url, headers=_HEADERS, max_bytes=MAX_PAGE, timeout=20.0)
        async for finding in read_site(ctx, self.name, "page links", first, entity, None):
            yield finding
