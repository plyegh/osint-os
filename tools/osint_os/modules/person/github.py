"""person.github — public GitHub profile for a username (passive, api.github.com).

``GET /users/<name>`` (the public profile card), ``/users/<name>/social_accounts`` (its links,
"accessible by anyone") and the README that a person shows on the profile (``/repos/<name>/<name>/readme``):
three of the 60 requests an hour without a token. When one of the last two fails, the profile stays and the
answer is ``partial``. Of the README only links to profiles and ``mailto:`` addresses are taken. Deliberately
NOT implemented: mining public events / commit metadata for author e-mail addresses. Those are frequently
exposed by accident (git config), not published by the person, so harvesting them is more
invasive than this default module should be; an analyst who needs it must do it deliberately.
Optional token from the keyring (``github_token``) only raises the rate limit (60/h -> 5000/h).
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, EgressDenied, Module, ModuleError
from ._accounts import account
from ._common import _check_status, as_dict, as_list, fetch_json, first, info, mk, rel, s, warn
from ._profiles import github, linked, pick, read_text

API = "https://api.github.com/users/"
README = "https://api.github.com/repos/{0}/{0}/readme"
MAX_README, MAX_LINKS, MAX_EMAILS = 300_000, 60, 10
_KINDS = ("mentions", "links_to")
# "_" occurs only in accounts that a company manages, and those have no public profile
_LOGIN = re.compile(r"[a-z0-9][a-z0-9-]{0,38}", re.IGNORECASE)


class GitHubProfile(Module):
    name = "person.github"
    title = "GitHub profile"
    title_ko = "GitHub 프로필"
    description = "Public GitHub profile (name, company, location) and the accounts linked in it."
    description_ko = (
        "사용자 이름의 공개 GitHub 프로필(이름, 회사, 위치)과 거기에 연결된 계정을 조회합니다."
    )
    category = "person"
    input_types = frozenset({"username"})
    output_types = frozenset({"account", "url", "organization", "username", "email"})
    level = "passive"
    hosts = ("api.github.com",)
    rate_per_host = 0.5
    timeout = 60.0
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

        if blog := s(p.get("blog"), 300):
            blog = blog if "://" in blog else f"https://{blog}"
            for x in linked(n, acc, blog, ev, "github-profile", by=acc.value):
                yield x
        if tw := s(p.get("twitter_username"), 50):
            for x in linked(n, acc, f"https://x.com/{tw}", ev, "github-profile"):
                yield x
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

        missing = []
        left = str(f.resp.headers.get("x-ratelimit-remaining", "")).strip()
        if left.isdigit() and int(left) < 2:
            missing.append("the linked accounts and the README (no requests left for this hour)")
        else:
            organization = p.get("type") == "Organization"      # their README is somewhere else
            for part in (self._social, *(() if organization else (self._readme,))):
                try:
                    async for x in part(ctx, acc, user, headers):
                        yield x
                except (ModuleError, EgressDenied) as e:
                    missing.append(f"{'the README' if part == self._readme else 'the linked accounts'} ({e})")
                    if getattr(e, "code", "") == "rate_limited":
                        break
        if missing:
            yield warn(f"github: could not read {' and '.join(missing)}", "partial", _KINDS)

    async def _social(self, ctx: Context, acc: Entity, user: str, headers: dict[str, str]
                      ) -> AsyncIterator[Finding]:
        f = await fetch_json(ctx, f"{API}{user}/social_accounts", what="github", headers=headers,
                             max_bytes=100_000)
        if f is None:
            return
        if not isinstance(f.data, list):
            raise ModuleError("unexpected response shape")
        yield f.evidence
        for row in as_list(f.data, 20, *_KINDS):
            for x in linked(self.name, acc, s(as_dict(row).get("url"), 2000) or "", f.evidence.sha256,
                            "github-social-accounts", me=True, by=acc.value):
                yield x

    async def _readme(self, ctx: Context, acc: Entity, user: str, headers: dict[str, str]
                      ) -> AsyncIterator[Finding]:
        url = README.format(user)
        r = await ctx.http.get(url, headers={**headers, "Accept": "application/vnd.github.raw+json"},
                               max_bytes=MAX_README, timeout=30.0)
        # 404: there is none. Another address: the repository was renamed or given to somebody else
        if r.status == 404 or r.url.lower() != url:
            return
        _check_status(r, "github")
        if not r.content.strip():
            return
        ev = await ctx.save_evidence(r.content, url=r.url, content_type="text/plain",
                                     note=f"{self.name}: profile README")
        yield ev
        found = read_text(r.content, url)
        for link in first(list(pick(found.links, github(user))[0]), MAX_LINKS, *_KINDS):
            for x in linked(self.name, acc, link, ev.sha256, "github-readme", by=acc.value):
                yield x
        for address in first(found.emails, MAX_EMAILS, "mentions"):
            if mail := mk("email", address, self.name, evidence=ev.sha256,
                          published_on="GitHub profile README"):
                yield mail
                yield rel(acc, mail, "mentions", self.name, via="github-readme", certainty="one_way")
        if r.truncated:
            yield warn("github: the README is very long, only the beginning was read", "partial", _KINDS)
