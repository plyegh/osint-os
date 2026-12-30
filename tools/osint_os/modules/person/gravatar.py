"""person.gravatar — public Gravatar profile for an e-mail address (passive).

The address is never sent: only its SHA-256 hash (``sha256(lower(trim(email)))``, supported by
Gravatar alongside the legacy MD5) in ``GET https://gravatar.com/<hash>.json``. The legacy
endpoint may redirect to ``en.gravatar.com``, so both hosts are declared.
"""

from __future__ import annotations

import hashlib
from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._accounts import account
from ._common import as_dict, as_list, fetch_json, info, mk, rel, s


def gravatar_hashes(email: str) -> dict[str, str]:
    e = email.strip().lower().encode()
    return {"sha256": hashlib.sha256(e).hexdigest(), "md5": hashlib.md5(e, usedforsecurity=False).hexdigest()}


class Gravatar(Module):
    name = "person.gravatar"
    title = "Gravatar profile"
    title_ko = "Gravatar 프로필"
    description = ("Public Gravatar profile (display name, linked accounts, URLs) for an e-mail address; "
                   "only a hash of it is sent.")
    description_ko = "이메일 해시로 공개 Gravatar 프로필(표시 이름, 연결된 계정, URL)을 조회합니다."
    category = "person"
    input_types = frozenset({"email"})
    output_types = frozenset({"account", "url", "username"})
    level = "passive"
    hosts = ("gravatar.com", "en.gravatar.com")
    rate_per_host = 1.0
    timeout = 30.0
    catalog_refs = ("gravatar",)

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        h = gravatar_hashes(entity.value)
        f = await fetch_json(
            ctx, f"https://gravatar.com/{h['sha256']}.json", what="gravatar", max_bytes=1_000_000
        )
        if f is None:
            yield mk("email", entity.value, n, gravatar={"profile": False, **h}) or entity
            yield info("gravatar: no public profile for this address", "no_result")
            return
        yield f.evidence
        ev = f.evidence.sha256
        entries = as_list(as_dict(f.data).get("entry"), 1)
        if not entries or not isinstance(entries[0], dict):
            raise ModuleError("gravatar: unexpected response shape")
        p = entries[0]
        uname = s(p.get("preferredUsername"), 100)
        profile_url = s(p.get("profileUrl"), 300) or (f"https://gravatar.com/{uname}" if uname else None)
        acc = account(
            n,
            profile_url or f"https://gravatar.com/{h['sha256']}",
            "Gravatar",
            uname,
            evidence=ev,
            display_name=s(p.get("displayName"), 200),
            about=s(p.get("aboutMe"), 1000),
            location=s(p.get("currentLocation"), 200),
            avatar_url=s(p.get("thumbnailUrl"), 300),
            job_title=s(p.get("job_title"), 200),
            company=s(p.get("company"), 200),
        )
        if acc is None:
            raise ModuleError("gravatar: profile URL invalid")
        yield mk("email", entity.value, n, gravatar={"profile": True, **h}) or entity
        yield acc
        yield rel(entity, acc, "has_account", n, site="Gravatar")

        for a in as_list(p.get("accounts"), 50):
            a = as_dict(a)
            url = s(a.get("url"), 500)
            if not url:
                continue
            linked = account(
                n,
                url,
                s(a.get("shortname"), 50) or s(a.get("name"), 50) or "unknown",
                s(a.get("username"), 100),
                evidence=ev,
                verified=a.get("verified") if isinstance(a.get("verified"), bool) else None,
                claimed_by="gravatar-profile",
            )
            if linked and linked.id != acc.id:
                yield linked
                yield rel(
                    entity, linked, "has_account", n, via="gravatar", verified=linked.attrs.get("verified")
                )
        for u in as_list(p.get("urls"), 50):
            url = mk("url", as_dict(u).get("value"), n, evidence=ev, title=s(as_dict(u).get("title"), 200))
            if url:
                yield url
                yield rel(acc, url, "links_to", n, via="gravatar-profile")
