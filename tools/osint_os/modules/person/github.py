"""person.github — public GitHub profile for a username (passive, api.github.com).

Only ``GET /users/<username>`` (the public profile card). Deliberately NOT implemented: mining
public events / commit metadata for author e-mail addresses. Those addresses are frequently
exposed by accident (git config), not published by the person, so harvesting them is more
invasive than this default module should be; an analyst who needs it must do it deliberately.
Optional token from the keyring (``github_token``) only raises the rate limit (60/h -> 5000/h).
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._accounts import account
from ._common import as_dict, fetch_json, info, mk, rel, s

API = "https://api.github.com/users/"
# "_" occurs only in accounts that a company manages, and those have no public profile
_LOGIN = re.compile(r"[a-z0-9][a-z0-9-]{0,38}", re.IGNORECASE)


class GitHubProfile(Module):
    name = "person.github"
    title = "GitHub profile"
    title_ko = "GitHub 프로필"
    description = "Public GitHub profile (name, company, blog, location, linked X/Twitter) for a username."
    description_ko = (
        "사용자 이름의 공개 GitHub 프로필(이름, 회사, 블로그, 위치, 연결된 X/Twitter)을 조회합니다."
    )
    category = "person"
    input_types = frozenset({"username"})
    output_types = frozenset({"account", "url", "organization", "username", "email"})
    level = "passive"
    hosts = ("api.github.com",)
    rate_per_host = 0.5
    timeout = 30.0
    catalog_refs = ()
    volatile_attrs = ("followers",)
    probe = ("username", "octocat")  # the mascot of GitHub, the example of its documentation

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        user = entity.value
        if not _LOGIN.fullmatch(user):
            yield info("github: no public account can have this name (only a-z, 0-9 and -, up to 39), "
                       "nothing asked", "not_a_name_there")
            return
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        token = ctx.secret("github_token")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        f = await fetch_json(ctx, API + user, what="github", headers=headers, max_bytes=500_000)
        if f is None:
            return
        yield f.evidence
        ev = f.evidence.sha256
        p = as_dict(f.data)
        login = s(p.get("login"), 39)
        if not login or login.lower() != user:
            raise ModuleError("github: unexpected response (login mismatch)")
        acc = account(
            n,
            f"https://github.com/{user}",
            "GitHub",
            login,
            evidence=ev,
            github_id=p.get("id") if isinstance(p.get("id"), int) else None,
            type=s(p.get("type"), 20),
            display_name=s(p.get("name"), 200),
            bio=s(p.get("bio"), 500),
            location=s(p.get("location"), 200),
            company=s(p.get("company"), 200),
            blog=s(p.get("blog"), 300),
            avatar_url=s(p.get("avatar_url"), 300),
            public_repos=p.get("public_repos") if isinstance(p.get("public_repos"), int) else None,
            followers=p.get("followers") if isinstance(p.get("followers"), int) else None,
            created_at=s(p.get("created_at"), 40),
            updated_at=s(p.get("updated_at"), 40),
        )
        if acc is None:
            return
        yield acc
        yield rel(entity, acc, "has_account", n, site="GitHub")

        blog = s(p.get("blog"), 300)
        if blog:
            u = mk("url", blog if "://" in blog else f"https://{blog}", n, evidence=ev)
            if u:
                yield u
                yield rel(acc, u, "links_to", n, via="github-profile")
        tw = s(p.get("twitter_username"), 50)
        if tw:
            un = mk("username", tw, n, evidence=ev, site="X/Twitter")
            if un:
                yield un
                yield rel(acc, un, "mentions", n, via="github-profile")
                xacc = account(
                    n,
                    f"https://x.com/{un.value}",
                    "X/Twitter",
                    un.value,
                    evidence=ev,
                    claimed_by="github-profile",
                )
                if xacc:
                    yield xacc
                    yield rel(un, xacc, "has_account", n)
        email = mk("email", p.get("email"), n, evidence=ev, published_on="GitHub profile")
        if email:
            yield email
            yield rel(acc, email, "mentions", n, via="github-profile")
        company = s(p.get("company"), 200)
        if company:
            org = mk("organization", company.lstrip("@"), n, evidence=ev)
            if org:
                yield org
                yield rel(acc, org, "mentions", n, via="github-company")
