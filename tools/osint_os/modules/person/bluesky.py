"""person.bluesky — public Bluesky profile of a handle (passive).

``GET https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=<handle>`` (lexicon
``app.bsky.actor.defs#profileViewDetailed``, "does not require auth"). Handles are host names, so only a
user name with a dot is asked. Status 400 also carries the answers "Profile not found", ``AccountTakedown``
and ``AccountDeactivated``. A handle outside ``bsky.social`` is a name its owner proved to control through
DNS or a file on that host. ``searchPosts`` is not used.
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._accounts import account
from ._common import _check_status, as_dict, as_list, info, loads, mk, rel, s

API = "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile"
_HANDLE = re.compile(
    r"(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")
_DID = re.compile(r"did:[a-z]+:[A-Za-z0-9._:%-]{1,200}")
_CLOSED = {"AccountTakedown": "suspended", "AccountDeactivated": "deactivated"}
MAX_LINKS = 10


def _refusal(content: bytes) -> dict[str, Any]:
    try:
        return as_dict(json.loads(content))
    except (ValueError, RecursionError):
        return {}


class Bluesky(Module):
    name = "person.bluesky"
    title = "Bluesky profile"
    title_ko = "Bluesky 프로필"
    description = (
        "Public Bluesky profile (name, text, counts, links) of a handle with a dot, such as "
        "alice.bsky.social, or of a domain used as a handle."
    )
    description_ko = (
        "alice.bsky.social처럼 점이 있는 핸들이나 핸들로 쓰이는 도메인의 공개 Bluesky 프로필(이름, 소개, "
        "수치, 링크)을 가져옵니다."
    )
    category = "person"
    input_types = frozenset({"username", "domain"})
    output_types = frozenset({"account", "url", "domain"})
    level = "passive"
    hosts = ("public.api.bsky.app",)
    rate_per_host = 1.0
    timeout = 60.0
    catalog_refs = ()
    volatile_attrs = ("followers",)
    probe = ("username", "bsky.app")  # the account of Bluesky itself

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        handle = entity.value.lower()
        if not _HANDLE.fullmatch(handle):
            yield info("bluesky: not a Bluesky handle (they look like name.bsky.social), nothing asked",
                       "not_a_name_there")
            return
        resp = await ctx.http.get(API, params={"actor": handle}, max_bytes=1_000_000)
        refusal = _refusal(resp.content) if resp.status == 400 else {}
        status = _CLOSED.get(str(refusal.get("error")))
        if refusal.get("message") == "Profile not found":
            if entity.type != "domain":         # hardly any domain is a handle: nothing worth a note
                yield info("bluesky: no profile with this handle", "no_result")
            return
        if not status:
            _check_status(resp, "bluesky")
        if resp.truncated:
            raise ModuleError("bluesky: response exceeded the size limit")
        p = {} if status else as_dict(loads(resp.content, "bluesky"))
        did = p.get("did")
        if not status:
            if not isinstance(did, str) or not _DID.fullmatch(did):
                raise ModuleError("bluesky: unexpected response shape")
            if str(p.get("handle")).lower() not in (handle, "handle.invalid"):
                raise ModuleError("bluesky: the answer is not about this handle")
        verified_handle = not status and p.get("handle") != "handle.invalid"
        evidence = await ctx.save_evidence(
            resp.content, url=resp.url, content_type=str(resp.headers.get("content-type", ""))[:100],
            note=f"{ctx.module}: bluesky")
        yield evidence
        ev = evidence.sha256
        labels = [x for x in (s(as_dict(v).get("val"), 60) for v in as_list(p.get("labels"), 20)) if x]
        verified = as_dict(p.get("verification")).get("verifiedStatus")
        acc = account(
            n, f"https://bsky.app/profile/{handle}", "Bluesky", handle, evidence=ev,
            status=status, did=did, display_name=s(p.get("displayName"), 200), about=s(p.get("description")),
            pronouns=s(p.get("pronouns"), 60), avatar_url=s(p.get("avatar"), 300),
            followers=_count(p.get("followersCount")), following=_count(p.get("followsCount")),
            posts=_count(p.get("postsCount")), created_at=s(p.get("createdAt"), 40),
            verified=True if verified == "valid" else None, labels=labels,
            handle_check_failed=True if not status and not verified_handle else None,
            asks_not_to_be_shown_logged_out=True if "!no-unauthenticated" in labels else None,
        )
        if acc is None:
            raise ModuleError("bluesky: profile URL invalid")
        yield acc
        yield rel(entity, acc, "has_account", n, site="Bluesky")
        if status:
            yield info(f"bluesky: the account exists but is {status}")
            return
        if verified_handle and entity.type == "username" and not handle.endswith(".bsky.social"):
            dom = mk("domain", handle, n, evidence=ev)
            if dom:
                yield dom
                yield rel(acc, dom, "links_to", n, via="bluesky-handle", owner_controls_name=True)
        links = [as_dict(v) for v in as_list(p.get("links"), MAX_LINKS)] or [{"url": p.get("website")}]
        for link in links:
            url = mk("url", link.get("url"), n, evidence=ev, title=s(link.get("title"), 200))
            if url:
                yield url
                yield rel(acc, url, "links_to", n, via="bluesky-profile")


def _count(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None
