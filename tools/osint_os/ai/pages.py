"""Which addresses an AI may open, and what it has read lately (used by ``policy.PolicyGateway``).

A model that follows an instruction hidden in a page could carry case data out in an address: the server of
``https://evil.example/?d=<data>`` reads it. With the case setting ``ai_web`` the investigator accepts
visits, so the rule only keeps the opening small. An address is allowed when

* the investigator entered it, or a module or page of this case gave it (``known_without_ai``: what a module
  made of a long text that the AI itself typed does not count; a link on a page opened since the gateway
  started does);
* it is short and plain: see ``plain``.

What this does not stop: a short address carries up to about 240 characters, and the choice between many
offered links says something too. It makes leaking slow and visible (every address is in the audit log), not
impossible. Cases that must not leak at all: leave ``ai_web`` off. ``Pages.spend`` allows ``MAX_SHORT``
different ones in an hour and case.
"""
from __future__ import annotations

import collections
import re
from collections.abc import Mapping, Set
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote_plus, urlsplit

from ..core.detect import file_extension, known_tld
from ..core.runtime import known_without_ai

if TYPE_CHECKING:
    from ..core.leads import Offer

MAX_HOST, MAX_PATH, MAX_QUERY, MAX_LABELS = 60, 100, 80, 5
MAX_NAME = 64
MAX_CASES, MAX_ADDRESSES, MAX_PAGES, KEEP_SECONDS = 16, 20_000, 16, 900.0
MAX_OFFERS = 5000
#: Addresses and names in an hour that are allowed only because they are short. A whole investigation of our
#: tests opened fewer than 60 addresses, most of them links of pages, which do not count.
MAX_SHORT, HOUR = 60, 3600.0
MAX_SHOWN_ON = 20
PER_PAGE = 40, 20               # links of a page to other sites, within the site: twice what ``leads`` shows
#: github.com/name, //shop.example/x, shop.example, shop.example:8443: the host, and what follows it
_NO_SCHEME = re.compile(r"(?i)(?://)?((?:[^\W_][\w-]{0,62}\.){1,8}(?:xn--[a-z0-9-]{2,59}|[^\W\d_]{2,24}))"
                        r"(?::\d{1,5})?([/?#]\S{0,2000})?")
_URL = re.compile(r"(?i)https?://[^\s<>\"'`\\]{3,4000}")
_MODULE = re.compile(r"(?:infra|person|media|web)\.[a-z0-9_]+")         # media.codes: no host


def from_elsewhere(case: Any, page: Mapping[str, Any]) -> tuple[dict[str, str], list[dict[str, Any]]]:
    """(picture of this page -> the site that has it, when that is not the site of the page; those of these
    sites that are in the case, with the number of pictures that the page itself loads from there). Names are
    compared as they are: ``shop.com`` and ``shop.co.kr`` are two sites here. Pictures of visitors and the
    hosts of big services say nothing about the owner."""
    from ..core.hosts import live_address, provider_name, site_of
    from ..core.webrender import host_of

    def site(url: str) -> str:
        return site_of(host_of(live_address(url)))
    images = page["page"].images
    away = {x.url: s for x in images if (s := site(x.url)) != site(page["url"])}
    count = collections.Counter(away[x.url] for x in images if x.url in away and x.loaded and not x.visitor)
    known = [s for s in count if not provider_name(s) and any(
        e["value"] not in away and (e["value"] == s or e["value"].endswith("." + s) if e["type"] == "domain"
                                    else site(e["value"]) == s)
        for t in ("domain", "url") for e in case.entities(type=t, q=s, limit=500))]
    return away, [{"site": s, "pictures": count[s]} for s in known]


def _alike(url: str) -> list[str]:
    """The same address with and without TLS, "www." and a slash at the end."""
    u = urlsplit(url)
    host, path = u.netloc.removeprefix("www."), u.path.rstrip("/")
    query = f"?{u.query}" if u.query else ""
    return [f"{scheme}://{www}{host}{path}{slash}{query}" for scheme in ("https", "http")
            for www in ("", "www.") for slash in ("", "/")]


def _addresses(said: str) -> list[str]:
    """The addresses that a source names, with their scheme; [] for other words."""
    if found := [m[0].rstrip(".,;:!?)]}*_") for m in _URL.finditer(said)]:
        return found[:5]
    said = said.strip()
    m = _NO_SCHEME.fullmatch(said)
    if m is None or not m[2] and (_MODULE.fullmatch(said) or file_extension(said) or not known_tld(m[1])):
        return []
    return [f"https://{said.removeprefix('//')}"]


def only_address(line: str) -> bool:
    """Is this line of a text nothing but an address?"""
    line = line.strip()
    return bool(_URL.fullmatch(line) or not _URL.search(line) and _addresses(line))


def plain_host(host: str) -> bool:
    return 0 < len(host) <= MAX_HOST and host.count(".") < MAX_LABELS


def plain(url: str) -> bool:
    """Short enough to type: ``https://github.com/name``, or a search page with a few words."""
    try:
        u = urlsplit(url)
    except ValueError:                  # https://[x.example/a: an account may have any value
        return False
    return (plain_host(u.hostname or "") and len(unquote_plus(u.path)) <= MAX_PATH
            and len(unquote_plus(u.query)) <= MAX_QUERY)


class Pages:
    """In memory only: after a restart the AI opens the page again that a link was on."""

    def __init__(self) -> None:
        # address -> (the page it is on, whether only visitors link to it there)
        self._links: collections.OrderedDict[str, dict[str, tuple[str, bool]]] = collections.OrderedDict()
        # what pages link to: address -> link; left there by visitors; page -> how many more it has
        self._offers: collections.OrderedDict[
            str, tuple[dict[str, Offer], dict[str, None], dict[str, int]]] = collections.OrderedDict()
        # pictures that pages show: address -> ids of these pages
        self._images: collections.OrderedDict[str, dict[str, list[str]]] = collections.OrderedDict()
        self._read: collections.OrderedDict[tuple[str, str, bool], tuple[float, dict[str, Any]]] = \
            collections.OrderedDict()
        # short ones that nothing gave: id -> when it went out last. Other cases never push them out
        self._short: dict[str, dict[str, float]] = {}

    def _case(self, case: Any) -> str:
        return f"{case.path}|{case.settings['created']}"

    def offer(self, case: Any, urls: list[str], page: str = "", visitors: Set[str] = frozenset()) -> None:
        """These addresses may be opened. ``page``: id of the entity of the page they are on. ``visitors``:
        those that only visitors of the page left there."""
        key = self._case(case)
        links = self._links.setdefault(key, {})
        self._links.move_to_end(key)
        for url in urls:
            if url not in links or links[url][1] and url not in visitors:
                links[url] = page, url in visitors
        while len(links) > MAX_ADDRESSES:
            del links[next(iter(links))]
        while len(self._links) > MAX_CASES:
            self._links.popitem(last=False)

    def offer_text(self, case: Any, text: str) -> None:
        """Addresses in what the investigator wrote to the chat of Studio."""
        from ..core.entities import InvalidEntity, normalize
        urls = []
        for m in _URL.finditer(text):
            try:
                urls.append(normalize("url", m[0].rstrip(".,;:!?)]}*_")))
            except InvalidEntity:
                continue
        self.offer(case, urls[:200])

    def came_from(self, case: Any, url: str) -> str:
        return self._links.get(self._case(case), {}).get(url, ("", False))[0]

    def by_visitor(self, case: Any, url: str) -> bool:
        return self._links.get(self._case(case), {}).get(url, ("", False))[1]

    def show(self, case: Any, page: str, images: list[str]) -> None:
        """``page`` (id) shows these pictures: one address can be on the pages of several sites."""
        key = self._case(case)
        shown = self._images.setdefault(key, {})
        self._images.move_to_end(key)
        for url in images:
            pages = shown.setdefault(url, [])
            if page not in pages and len(pages) < MAX_SHOWN_ON:
                pages.append(page)
        while len(shown) > MAX_ADDRESSES:
            del shown[next(iter(shown))]
        while len(self._images) > MAX_CASES:
            self._images.popitem(last=False)

    def shown_on(self, case: Any, url: str) -> list[str]:
        return list(self._images.get(self._case(case), {}).get(url, ()))

    # -------------------------------------------------- links that nobody has followed yet, for ``leads``
    def keep_offers(self, case: Any, offers: list[Offer], visitors: Set[str]) -> None:
        """The links of one page, its owner's and those of visitors: a few of it, so that no page pushes the
        others out."""
        key = self._case(case)
        links, theirs, more = kept = self._offers.setdefault(key, ({}, {}, {}))
        self._offers.move_to_end(key)
        offers = sorted(offers, key=lambda o: not o.me)
        some = [o for same, most in enumerate(PER_PAGE)
                for o in [o for o in offers if o.same_site == bool(same)][:most]]
        for o in some:
            links.setdefault(o.url, o)
        if offers:
            more[offers[0].page] = len(offers) - len(some)
        theirs.update(dict.fromkeys(visitors))
        for old in kept:
            while len(old) > MAX_OFFERS:
                del old[next(iter(old))]
        while len(self._offers) > MAX_CASES:
            self._offers.popitem(last=False)

    def offers(self, case: Any) -> tuple[list[Offer], int, int]:
        """(links on pages read since the gateway started, how many more only visitors left, how many more
        there are on pages with very many)"""
        links, theirs, more = self._offers.get(self._case(case), ({}, {}, {}))
        return list(links.values()), len(theirs.keys() - links.keys()), sum(more.values())

    def known(self, case: Any, entity: Any) -> bool:
        """Did the investigator, a source or a page give this value?"""
        if entity.type == "url" and entity.value in self._links.get(self._case(case), {}):
            return True
        row = case.store.get_entity(entity.id)
        return row is not None and known_without_ai(row)

    def spend(self, case: Any, entity: Any, now: float) -> bool:
        """This value goes out now. False: it is only short, and there were ``MAX_SHORT`` others of that
        kind in the last hour."""
        if self.known(case, entity):
            return True
        key = self._case(case)
        sent = self._short[key] = {k: at for k, at in self._short.get(key, {}).items() if now - at < HOUR}
        if entity.id not in sent and len(sent) >= MAX_SHORT:
            return False
        sent[entity.id] = now
        return True

    def allowed(self, case: Any, entity: Any) -> bool:
        """May the AI send this value out (as an address, a host name or a user name)?"""
        if self.known(case, entity):
            return True
        if entity.type in ("url", "account") and "://" in entity.value:
            return plain(entity.value)
        if entity.type in ("domain", "email"):
            return plain_host(entity.value.rpartition("@")[2]) and len(entity.value) <= 2 * MAX_NAME
        return len(entity.value) <= MAX_NAME

    def unseen(self, case: Any, sources: list[str]) -> dict[str, int]:
        """Those of ``sources`` that are an address which nobody opened here (or which did not answer as a
        page), and which stands neither in the case nor on a page read since the gateway started. For the bare
        name of a host any page there will do. Other words ("RDAP", an id) are not judged. The value is 0, or
        the status when the address was opened and answered that there is no page (404, 410)."""
        from ..core.entities import InvalidEntity, normalize
        links, out = self._links.get(self._case(case), {}), dict[str, int]()
        for said in dict.fromkeys(sources):
            for address in _addresses(said):
                try:
                    some = _alike(normalize("url", address))
                except (InvalidEntity, ValueError):
                    continue
                if not any(x in links for x in some) and not case.store.has_address(some) and not any(
                        (row := case.store.get_entity(f"{t}:{x}")) and known_without_ai(row)
                        for t in ("url", "account") for x in some) and not (
                            "://" not in said and self._host_seen(case, list(links), some[0])):
                    out[said] = case.store.missing_page(some)
                    if not out[said]:
                        break
        return out

    @staticmethod
    def _host_seen(case: Any, links: list[str], address: str) -> bool:
        """For a source without a path: is this host in the case, or was a page of it opened or linked to?"""
        u = urlsplit(address)
        if u.path not in ("", "/") or u.query:
            return False
        host = (u.hostname or "").removeprefix("www.")
        if any((row := case.store.get_entity(f"domain:{x}")) and known_without_ai(row)
               for x in (host, f"www.{host}")):
            return True
        starts = tuple(x for x in _alike(address) if x.endswith("/"))
        return any(x.startswith(starts) for x in links) or bool(case.store.has_address(starts, below=True))

    # -------------------------------------------------- pages read lately, for ``offset`` and ``find``
    def recall(self, case: Any, url: str, render: bool, now: float) -> dict[str, Any] | None:
        at, page = self._read.get((self._case(case), url, render), (0.0, None))
        return page if now - at < KEEP_SECONDS else None

    def remember(self, case: Any, url: str, render: bool, now: float, page: dict[str, Any]) -> None:
        self._read[self._case(case), url, render] = now, page
        self._read.move_to_end((self._case(case), url, render))
        while len(self._read) > MAX_PAGES:
            self._read.popitem(last=False)
