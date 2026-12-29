"""person.github_site and person.page_links: the profiles a person names on a page of their own.

``github_site`` (passive) reads ``https://<user name>.github.io/``: GitHub serves it, the owner sees no
visit. ``page_links`` (direct) reads any other web page, on the server of its owner. Both read the page
itself and at most three pages of the same site whose address says "about", "contact" or the like. They take
links and ``mailto:`` addresses, nothing else: no phone numbers, birthdays, or names of other people from
the text. The linked profiles are not opened: Instagram, LinkedIn and others show them only after a login,
which this program never does.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from urllib.parse import urlsplit

from ...core.entities import Entity, Finding
from ...core.module import Context, EgressDenied, HttpResponse, Module, ModuleError
from ._accounts import account
from ._common import first, info, mk, rel, warn
from ._profiles import PageLinks, Profile, github, linked, on_platform, pick, profile_of, read_html

MAX_PAGE = 1_000_000
MAX_PROFILES, MAX_EMAILS = 60, 20
_KINDS = ("mentions", "links_to")
_MORE = re.compile(r"/(?:[a-z]{2}/)?(?:about|about-me|aboutme|contact|profile|resume|cv|whoami)"
                   r"(?:\.html?|/)?", re.IGNORECASE)
_LOGIN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?")
_ELSEWHERE = re.compile(r"host '([a-z0-9.-]+)' is not declared")        # core/egress.py


async def _get(ctx: Context, url: str) -> HttpResponse:
    return await ctx.http.get(url, headers={"Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"},
                              max_bytes=MAX_PAGE, timeout=20.0)


async def _open(ctx: Context, url: str) -> HttpResponse | str:
    """The page, or the address of the other host that it sends its visitors on to. The network rules
    refuse to go there, before anything is sent or looked up, and the refusal names the host. A redirect from
    https to http is refused without a name (GitHub does that for a domain without a certificate): then http
    is asked."""
    try:
        return await _get(ctx, url)
    except EgressDenied as e:
        if m := _ELSEWHERE.search(str(e)):
            return f"{url.partition(':')[0]}://{m[1]}/"
        if not url.startswith("https:") or "refusing https -> http" not in str(e):
            raise
    return await _open(ctx, "http" + url[5:])


def _is_html(r: HttpResponse) -> bool:
    return "html" in str(r.headers.get("content-type", "")).lower() \
        or r.content[:200].lstrip().lower().startswith((b"<!doctype html", b"<html"))


async def read_site(ctx: Context, what: str, url: str, subject: Entity, owner: Profile | None
                    ) -> AsyncIterator[Finding]:
    """What the page and its "about" pages link to. ``owner``: the account that led here."""
    n = ctx.module
    top = await _open(ctx, url)
    # the name on the account is left to the module that reads it
    acc = account(n, owner.url, owner.site) if owner else None
    if isinstance(top, str):
        page = mk("url", top, n, redirected_from=url, named_by_account=owner.url if owner else None)
        if page:
            if acc:
                yield acc
                if subject.type == "username":
                    yield rel(subject, acc, "has_account", n, site=acc.attrs["site"])
            yield page
            yield rel(acc or subject, page, "links_to", n, via="redirect", page=url, certainty="one_way")
        yield warn(f"{what}: the site sends its visitors on to {top}, which was not visited. Check that "
                   'address with "Links on a web page"', "partial", _KINDS)
        return
    if top.status in (404, 410):
        yield info(f"{what}: no page there", "no_result")
        return
    if top.status != 200:
        raise ModuleError(f"{what}: the site answered with HTTP {top.status}",
                          code={401: "blocked", 403: "blocked", 429: "rate_limited"}.get(top.status, "error"))
    if not top.content.strip() or not _is_html(top):
        raise ModuleError(f"{what}: there is no web page at this address", code="bad_input")

    host = urlsplit(top.url).hostname
    pages: list[tuple[str, PageLinks, str]] = []        # address, what it links to, evidence
    todo: list[HttpResponse | str] = [top]
    asked = {urlsplit(top.url).path.rstrip("/")}
    cut = False
    while todo:
        item = todo.pop(0)
        if isinstance(item, str):
            try:
                item = await _get(ctx, item)
            except EgressDenied:            # leads away from this site
                continue
            except ModuleError as e:
                yield warn(f"{what}: one more page could not be read ({e})", "partial", _KINDS)
                continue
            if item.status != 200 or not item.content.strip() or not _is_html(item):
                continue
        ev = await ctx.save_evidence(item.content, url=item.url, content_type="text/html",
                                     note=f"{n}: page" + (" (truncated)" if item.truncated else ""))
        yield ev
        found = read_html(item.content, item.url, str(item.headers.get("content-type", "")))
        cut = cut or found.cut or item.truncated
        pages.append((item.url, found, ev.sha256))
        if item is top:
            for u, mark in found.links.items():
                path = urlsplit(u).path
                if urlsplit(u).hostname == host and (mark == "redirect" or _MORE.fullmatch(path)) \
                        and path.rstrip("/") not in asked and len(todo) < 3:
                    asked.add(path.rstrip("/"))
                    todo.append(u)

    links: dict[str, str] = {}
    where: dict[str, tuple[str, str]] = {}          # address -> page that links to it, evidence
    mails: dict[str, tuple[str, str]] = {}
    for address, found, sha in pages:
        for u, mark in found.links.items():
            if urlsplit(u).hostname != host:
                links[u] = mark or links.get(u, "")
                where.setdefault(p.url if (p := profile_of(u, bool(mark))) else u, (address, sha))
        for m in found.emails:
            mails.setdefault(m, (address, sha))
    mine, others = pick(links, owner)
    page = mk("url", pages[0][0], n, evidence=pages[0][2], title=pages[0][1].title,
              other_profiles=others or None)
    if page is None:
        raise ModuleError(f"{what}: the address of the page cannot be used")
    yield page
    if page.id != subject.id and subject.type != "username":
        yield rel(subject, page, "links_to", n)
    both = False
    if owner and acc:
        both = any(found.names(owner) for _a, found, _s in pages)
        yield acc
        if subject.type == "username":
            yield rel(subject, acc, "has_account", n, site=owner.site)
        yield rel(acc, page, "links_to", n, certainty="both_ways" if both else "one_way")
        if both:
            yield rel(page, acc, "mentions", n, via="link", certainty="both_ways")
    for u in first(list(mine), MAX_PROFILES, *_KINDS):
        address, sha = where.get(u, pages[0][::2])
        for f in linked(n, page, u, sha, "link", me=bool(mine[u]), page=address, marked=mine[u] or None):
            yield f
    for m in first(list(mails), MAX_EMAILS, *_KINDS):
        address, sha = mails[m]
        if mail := mk("email", m, n, evidence=sha, published_on=address):
            yield mail
            yield rel(page, mail, "mentions", n, via="mailto", page=address, certainty="one_way")
    if cut:
        yield warn(f"{what}: the page is too long, only a part of it was read", "partial", _KINDS)
    if pages[0][1].scripted:
        yield warn(f"{what}: a script puts this page together in the browser, so its links cannot be read "
                   "here. Open the page yourself", "partial", _KINDS)
    elif not mine and not mails and not both:
        yield info(f"{what}: the page links to no profile that is known here", "no_result")


class GitHubSite(Module):
    name = "person.github_site"
    title = "GitHub Pages site"
    title_ko = "GitHub Pages 사이트 (github.io)"
    description = ("Reads the site <user name>.github.io, if there is one: the profiles and e-mail addresses "
                   "its owner links there, and whether it links back to the GitHub account.")
    description_ko = ("이름.github.io 사이트가 있으면 읽어서 주인이 걸어 둔 프로필 링크와 이메일 주소를 "
                      "찾고, GitHub 계정으로 되돌아오는 링크가 있는지 확인합니다.")
    category = "person"
    input_types = frozenset({"username"})
    output_types = frozenset({"url", "account", "username", "email"})
    level = "passive"
    hosts = ("*.github.io",)
    rate_per_host = 1.0
    timeout = 90.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        user = entity.value.lower()
        if not _LOGIN.fullmatch(user):
            yield info("github.io: no GitHub account can have this name, nothing asked", "not_a_name_there")
            return
        async for f in read_site(ctx, "github.io", f"https://{user}.github.io/", entity, github(user)):
            yield f


class PageLinksModule(Module):
    name = "person.page_links"
    title = "Links on a web page (direct)"
    title_ko = "웹페이지에 걸린 프로필 링크 (직접 방문)"
    description = ("Visits a web page and up to three \"about\" pages of the same site, and lists the "
                   "profiles and e-mail addresses linked there. Lists of other people are only counted.")
    description_ko = ("웹페이지와 같은 사이트의 소개 페이지(최대 3개)를 방문해 걸려 있는 프로필과 "
                      "이메일 주소를 찾습니다. 다른 사람들의 목록은 개수만 셉니다.")
    category = "person"
    input_types = frozenset({"url", "domain"})
    output_types = frozenset({"url", "account", "username", "email"})
    level = "direct"
    hosts = ()
    rate_per_host = 1.0
    timeout = 90.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        url = entity.value if entity.type == "url" else f"https://{entity.value}/"
        if on_platform(url):
            yield info("page links: this is a page of a platform, not a site of its owner; nothing asked",
                       "other_site")
            return
        site = profile_of(url)
        # the account that named this page, so that a link back can be seen
        owner = github(site.name) if site and site.site == "GitHub Pages" \
            else profile_of(str(entity.attrs.get("named_by_account") or ""))
        async for f in read_site(ctx, "page links", url, entity, owner):
            yield f
