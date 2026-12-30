"""person.mastodon: profile and latest posts of an account at a server of the fediverse (direct).

Mastodon's public API, without a login: ``GET /api/v1/accounts/lookup?acct=<name>`` and
``GET /api/v1/accounts/<id>/statuses?limit=40&exclude_reblogs=true``. Only the server in the address of the
input is asked. It can be the person's own, therefore ``direct``. Other programs with the same API answer too.

Who opted out of being found or indexed (``discoverable: false``, ``noindex: true``) keeps the posts to
themselves here: only the profile is read. ``/@name@other.server`` is the copy that one server keeps of an
account of another one. It stays an entity of its own: no server can speak for the accounts of another.

A link with ``verified_at`` is one where the server says it found a link back to the profile. Anybody can run
a server that says so: the relation names it (``checked_by``) and stays ``one_way`` until that page is read.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import unquote, urlsplit

from ...core.entities import Entity, Finding, InvalidEntity, normalize
from ...core.module import Context, EgressDenied, HttpResponse, Module, ModuleError
from ._accounts import account
from ._common import _check_status, as_dict, as_list, first, info, loads, mk, rel, warn
from ._profiles import linked, on_platform, profile_of
from ._text import address, clean, count, cut, html_text, when

MAX_FIELDS, MAX_POSTS, POST_TEXT = 20, 20, 300
_KINDS = ("mentions", "links_to")
_PATH = re.compile(r"/@([A-Za-z0-9_]+(?:[.-]+[A-Za-z0-9_]+)*)(?:@([A-Za-z0-9.-]{3,253}))?/?")
_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_ELSEWHERE = re.compile(r"host '([a-z0-9.-]+)' is not declared")        # core/egress.py


def _who(url: str) -> tuple[str, str, str] | None:
    """(host with port, name, other server or ""), or None when this is no profile address."""
    u = urlsplit(url)
    m = _PATH.fullmatch(unquote(u.path)[:400])
    if m is None or on_platform(url):
        return None
    try:
        other = normalize("domain", m[2]) if m[2] else ""
    except InvalidEntity:
        return None
    return u.netloc, m[1], "" if other == u.hostname else other


def _post(raw: Any, owner: str) -> dict[str, Any] | None:
    """One post as it is kept, or None for what is not a post of this account."""
    p = as_dict(raw)
    writer = as_dict(p.get("account")).get("id")
    if p.get("reblog") or (writer is not None and str(writer) != owner):
        return None
    if p.get("visibility") not in (None, "public", "unlisted"):
        return None
    text = html_text(p.get("content"), POST_TEXT)[0]
    if warning := clean(p.get("spoiler_text"), 100):
        text = cut(f"[{warning}] {text}".strip(), POST_TEXT)
    url = mk("url", address(p.get("url") or p.get("uri")), "")
    if not text and url is None:
        return None
    out = {"date": when(p.get("created_at")), "text": text, "url": url.value if url else None}
    if files := p.get("media_attachments"):
        out["media"] = len(files) if isinstance(files, list) else None
    return {k: v for k, v in out.items() if v is not None}


class Mastodon(Module):
    name = "person.mastodon"
    title = "Mastodon profile and posts (direct)"
    title_ko = "Mastodon 프로필과 글 (직접 방문)"
    description = ("Asks the server of a Mastodon address (https://server/@name) for the public profile, its "
                   "links and the 20 latest posts. Posts of people who opted out of search are not read.")
    description_ko = ("Mastodon 주소(https://서버/@이름)의 서버에서 공개 프로필과 링크, 최근 글 20개를 "
                      "가져옵니다. 검색에 나오지 않기로 한 사람의 글은 읽지 않습니다.")
    category = "person"
    input_types = frozenset({"account", "url"})
    output_types = frozenset({"account", "url", "username"})
    level = "direct"
    hosts = ()
    rate_per_host = 1.0
    timeout = 90.0
    catalog_refs = ()
    volatile_attrs = ("followers", "following", "posts_count")

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        try:
            who = _who(normalize("url", entity.value))
        except InvalidEntity:           # accounts of chat exports are names, not addresses
            who = None
        if who is None:
            yield info("mastodon: this is no address of the form https://server/@name, nothing asked",
                       "other_site")
            return
        netloc, name, other = who
        host = urlsplit(f"https://{netloc}").hostname or ""
        api = f"https://{netloc}/api/v1/accounts/"
        acct = f"{name}@{other}" if other else name
        try:
            r = await self._get(ctx, api + "lookup", {"acct": acct}, 1_000_000)
        except EgressDenied as e:
            m = _ELSEWHERE.search(str(e))
            if m is None:
                raise
            if m[1] == host:            # the network rules know the host of a url, not that of an account
                raise ModuleError("mastodon: the server of an account may not be visited from here. Run this "
                                  "check on the same address as a url", code="blocked") from e
            yield warn(f"mastodon: {host} sends its visitors on to {m[1]}, which was not visited. Check "
                       f"https://{m[1]}/@{name} instead", "partial")
            return
        if r.status in (404, 410):
            yield info(f"mastodon: {host} knows no account {acct}, or it is no server of this kind",
                       "no_result")
            return
        self._check(r)
        if r.truncated:
            raise ModuleError("mastodon: response exceeded the size limit")
        p = as_dict(loads(r.content, "mastodon"))
        uid, said = clean(p.get("id"), 65, mask=False), clean(p.get("acct"), 400, mask=False).lower()
        if not _ID.fullmatch(uid) or not said:
            raise ModuleError("mastodon: unexpected response shape")
        if said not in (acct.lower(), name.lower(), f"{name}@{host}".lower()):
            raise ModuleError("mastodon: the answer is not about this account")
        copy = other if said == acct.lower() else ""
        ev = await ctx.save_evidence(r.content, url=r.url, content_type="application/json",
                                     note=f"{n}: profile")
        yield ev

        fields = []
        links: list[tuple[str, str | None]] = []
        for f in map(as_dict, as_list(p.get("fields"), MAX_FIELDS, "fields", *_KINDS)):
            text, found = html_text(f.get("value"), 500)
            verified = when(f.get("verified_at"))
            row = {"name": clean(f.get("name"), 100), "value": text, "verified_at": verified}
            if row["name"] or text:
                fields.append({k: v for k, v in row.items() if v})
            if not found and re.fullmatch(r"https?://\S+", text):
                found = [text]
            # verified is a field that is one address and nothing else
            links += [(u, verified if i == 0 else None) for i, u in enumerate(found)]
        no_index, hidden = p.get("noindex") is True, p.get("discoverable") is False
        moved = address(as_dict(p.get("moved")).get("url"))
        acc = account(
            n, entity.value if entity.type == "account" else f"https://{netloc}/@{acct}", host, acct.lower(),
            evidence=ev.sha256, account_id=uid, display_name=clean(p.get("display_name"), 200),
            bio=html_text(p.get("note"), 1000)[0], created_at=when(p.get("created_at")),
            avatar_url=address(p.get("avatar")), followers=count(p.get("followers_count")),
            following=count(p.get("following_count")), posts_count=count(p.get("statuses_count")),
            fields=fields, copy_of_account_at=copy or None, moved_to=moved or None,
            status="suspended" if p.get("suspended") is True else None,
            opted_out_of_search=True if no_index or hidden else None,
            **{k: True for k in ("bot", "group", "locked", "memorial") if p.get(k) is True})
        if acc is None:
            raise ModuleError("mastodon: the address of the account cannot be used")
        yield acc
        if entity.type == "url":
            yield rel(entity, acc, "mentions", n, via="mastodon-address")
        if user := mk("username", name, n):
            yield user
            yield rel(user, acc, "has_account", n, site=host)
        if copy:
            for x in linked(n, acc, f"https://{copy}/@{name}", ev.sha256, "mastodon-copy", me=True):
                yield x
            yield info(f"mastodon: this is only the copy that {host} has of an account at {copy}; posts can "
                       f"be missing. The account itself: https://{copy}/@{name}", "copy_of_account")
        # the account or page that led here: when this profile names it too, both sides say so
        led = {x for k in ("claimed_by", "named_by_account") if (v := entity.attrs.get(k))
               for x in (v if isinstance(v, list) else [v]) if isinstance(x, str)}
        done = set()
        for url, verified in sorted(links, key=lambda x: x[1] is None):       # the proven ones win
            target = profile_of(url, True)
            where = target.url if target else url
            if where in done:
                continue
            done.add(where)
            page = None if target else mk("url", url, n)
            back = where in led or (page is not None and page.value in led)
            proof = {"verified_at": verified, "checked_by": host} if verified else {}
            for x in linked(n, acc, url, ev.sha256, "mastodon-profile", me=True, by=acc.value,
                            certainty="both_ways" if back else "one_way", **proof):
                yield x
        if moved:
            for x in linked(n, acc, moved, ev.sha256, "mastodon-moved", me=True):
                yield x

        if p.get("suspended") is True:
            yield info(f"mastodon: {host} has suspended this account, so its posts were not asked for",
                       "posts_not_read")
            return
        if no_index or hidden:
            yield info("mastodon: the owner of this account opted out of being found or indexed "
                       f"({'noindex' if no_index else 'discoverable: false'}), so only the profile was read, "
                       "not the posts", "posts_opted_out")
            return
        try:
            async for x in self._posts(ctx, acc, f"{api}{uid}/statuses", uid):
                yield x
        except (ModuleError, EgressDenied) as e:
            yield warn(f"mastodon: could not read the posts ({e})", "partial", ("posts",))

    async def _posts(self, ctx: Context, acc: Entity, url: str, uid: str) -> AsyncIterator[Finding]:
        r = await self._get(ctx, url, {"limit": "40", "exclude_reblogs": "true"}, 5_000_000)
        self._check(r)
        if r.truncated:
            raise ModuleError("the answer exceeded the size limit")
        rows = loads(r.content, "mastodon")
        if not isinstance(rows, list):
            raise ModuleError("unexpected response shape")
        yield await ctx.save_evidence(r.content, url=r.url, content_type="application/json",
                                      note=f"{self.name}: posts")
        posts = [x for x in (_post(row, uid) for row in as_list(rows, 40, "posts")) if x]
        if posts:
            more = mk("account", acc.value, self.name, posts=first(posts, MAX_POSTS, "posts"))
            if more:
                yield more
        else:
            yield info("mastodon: the server shows no public post of this account")

    async def _get(self, ctx: Context, url: str, params: dict[str, str], size: int) -> HttpResponse:
        return await ctx.http.get(url, params=params, headers={"Accept": "application/json"}, max_bytes=size,
                                  timeout=30.0)

    @staticmethod
    def _check(r: HttpResponse) -> None:
        if r.status in (401, 403):
            raise ModuleError(f"mastodon: the server shows this only after a login (HTTP {r.status}), and "
                              "this program never logs in", code="blocked")
        _check_status(r, "mastodon")
