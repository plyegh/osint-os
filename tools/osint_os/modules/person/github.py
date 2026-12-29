"""person.github — public GitHub profile for a username (passive, api.github.com).

``GET /users/<name>`` (the public profile card), ``/users/<name>/social_accounts`` (its links,
"accessible by anyone"), ``/users/<name>/repos`` (the 100 public repositories with the latest push) and the
README that a person shows on the profile (``/repos/<name>/<name>/readme``): four of the 60 requests an hour
without a token. When one of the last three fails, the profile stays and the answer is ``partial``. Of the
README the beginning is kept as text, and links to profiles and ``mailto:`` addresses are followed up. The
home page of a repository of their own is a lead like the one of the profile; that of a fork belongs to
somebody else. Deliberately
NOT implemented: mining public events / commit metadata for author e-mail addresses. Those are frequently
exposed by accident (git config), not published by the person, so harvesting them is more
invasive than this default module should be; an analyst who needs it must do it deliberately.
Optional token from the keyring (``github_token``) only raises the rate limit (60/h -> 5000/h).
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, EgressDenied, Module, ModuleError
from ._accounts import account
from ._common import _check_status, as_dict, as_list, fetch_json, first, info, mk, rel, s, warn
from ._profiles import github, linked, pick, read_text
from ._text import address, clean, count, markdown_text, when

API = "https://api.github.com/users/"
README = "https://api.github.com/repos/{0}/{0}/readme"
MAX_README, MAX_LINKS, MAX_EMAILS = 300_000, 60, 10
PER_PAGE, MAX_REPOS, MAX_LANGUAGES, MAX_HOMEPAGES, README_TEXT = 100, 15, 5, 15, 1500
_KINDS = ("mentions", "links_to")
# "_" occurs only in accounts that a company manages, and those have no public profile
_LOGIN = re.compile(r"[a-z0-9][a-z0-9-]{0,38}", re.IGNORECASE)


def _web(url: str) -> str:
    """People often leave out the https://."""
    return url if "://" in url else f"https://{url}"


class GitHubProfile(Module):
    name = "person.github"
    title = "GitHub profile"
    title_ko = "GitHub 프로필"
    description = ("Public GitHub profile (name, company, location), its repositories and README, and the "
                   "accounts and web pages linked there.")
    description_ko = (
        "사용자 이름의 공개 GitHub 프로필(이름, 회사, 위치), 저장소 목록과 README, 거기에 연결된 계정과 "
        "웹페이지를 조회합니다."
    )
    category = "person"
    input_types = frozenset({"username"})
    output_types = frozenset({"account", "url", "organization", "username", "email"})
    level = "passive"
    hosts = ("api.github.com",)
    rate_per_host = 0.5
    timeout = 60.0
    catalog_refs = ()
    volatile_attrs = ("followers", "repos.stars", "repos.pushed")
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
            yield info(f"github: there is no public account with the name {user} (HTTP 404)", "no_result")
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
            for x in linked(n, acc, _web(blog), ev, "github-profile", by=acc.value):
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
            missing.append("the linked accounts, the repositories and the README (no requests left for this "
                           "hour)")
        else:
            parts = [("the linked accounts", self._social), ("the repositories", self._repos)]
            if p.get("type") != "Organization":                 # their README is somewhere else
                parts.append(("the README", self._readme))
            for i, (what, part) in enumerate(parts):
                try:
                    async for x in part(ctx, acc, user, headers):
                        yield x
                except (ModuleError, EgressDenied) as e:
                    if getattr(e, "code", "") == "rate_limited":
                        missing.append(f"{', '.join(name for name, _part in parts[i:])} ({e})")
                        break
                    missing.append(f"{what} ({e})")
        if missing:
            yield warn(f"github: could not read {' and '.join(missing)}", "partial",
                       (*_KINDS, "repos", "languages", "readme"))
        elif (total := count(p.get("public_repos"))) and total > PER_PAGE:
            yield warn(f"github: only the {PER_PAGE} repositories with the latest push were read, of {total}",
                       "partial", (*_KINDS, "repos", "languages"))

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

    async def _repos(self, ctx: Context, acc: Entity, user: str, headers: dict[str, str]
                     ) -> AsyncIterator[Finding]:
        f = await fetch_json(ctx, f"{API}{user}/repos", what="github", headers=headers, max_bytes=3_000_000,
                             params={"sort": "pushed", "per_page": str(PER_PAGE)})
        if f is None:
            return
        if not isinstance(f.data, list):
            raise ModuleError("unexpected response shape")
        yield f.evidence
        rows = [r for r in map(as_dict, as_list(f.data, PER_PAGE, *_KINDS, "repos", "languages"))
                if clean(r.get("name"), 100) and r.get("private") is not True]
        own = [r for r in rows if r.get("fork") is not True]
        kept = []
        for r in first(own + [r for r in rows if r.get("fork") is True], MAX_REPOS, "repos"):
            repo = {"name": clean(r.get("name"), 100), "description": clean(r.get("description"), 200),
                    "homepage": address(r.get("homepage")), "language": clean(r.get("language"), 50),
                    "stars": count(r.get("stargazers_count")), "pushed": when(r.get("pushed_at")),
                    "fork": True if r.get("fork") is True else None}
            kept.append({k: v for k, v in repo.items() if v is not None and v != ""})
        used = Counter(x for r in own or rows if (x := clean(r.get("language"), 50)))
        languages = first([x for x, _n in used.most_common()], MAX_LANGUAGES, "languages")
        if kept and (more := mk("account", acc.value, self.name, repos=kept, languages=languages)):
            yield more
        homes: dict[str, str] = {}
        for r in own:
            if home := address(r.get("homepage")):
                homes.setdefault(_web(home), clean(r.get("name"), 100))
        for home, name in first(list(homes.items()), MAX_HOMEPAGES, *_KINDS):
            for x in linked(self.name, acc, home, f.evidence.sha256, "github-repo", by=acc.value, repo=name):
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
        if (text := markdown_text(r.content, README_TEXT)) and (
                more := mk("account", acc.value, self.name, readme=text)):
            yield more
        found = read_text(r.content, url)
        for link in first(list(pick(found.links, github(user))[0]), MAX_LINKS, *_KINDS):
            for x in linked(self.name, acc, link, ev.sha256, "github-readme", by=acc.value):
                yield x
        for email in first(found.emails, MAX_EMAILS, "mentions"):
            if mail := mk("email", email, self.name, evidence=ev.sha256,
                          published_on="GitHub profile README"):
                yield mail
                yield rel(acc, mail, "mentions", self.name, via="github-readme", certainty="one_way")
        if r.truncated:
            yield warn("github: the README is very long, only the beginning was read", "partial", _KINDS)
