"""person.gitxray — wrapper around Kali's ``gitxray`` (1.0.20, package list osint.list.chroot).

gitxray profiles a public GitHub repository and its contributors through the public GitHub
REST API only (api.github.com; passive towards the repository owner). We run

    gitxray --shush -outformat json --repository=https://github.com/<owner>/<repo>

``-outformat json`` without ``-out`` makes gitxray print its JSON report on stdout after the
ASCII banner (gx_output.Output.doOutput); the report is parsed with size limits. The argument is
a single ``--repository=<url>`` token built from a validated owner/repo pair, so no untrusted
text can become an option. Organisation mode (``-o``, scans every repository) is not offered.

Limits / policy:
* ``Context.run_bin`` has no way to hand an environment variable to the tool, so gitxray's
  ``GH_ACCESS_TOKEN`` cannot be supplied (and a token must never go into argv). It therefore
  runs unauthenticated (60 requests/hour): fine for small repositories; on larger ones GitHub's
  rate limit makes gitxray sleep until the module timeout and no report is produced.
* Like ``person.github``, commit-derived e-mail addresses (commit author / Co-authored-by /
  key UIDs) are **redacted** by default — in findings *and* in the stored evidence, which is
  the parsed report, not the raw stdout. Only addresses the contributor published on their
  profile are kept. Set ``modules."person.gitxray".include_commit_emails = true`` to keep them.
* VirusTotal integration stays off (``VT_API_KEY`` is never set in the sandbox).
* Plain Tor mode refuses this tool (no native proxy flag); it runs under tor-strict.
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import urlsplit

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._accounts import account
from ._common import as_dict, as_list, clip, first, info, mk, opt, opt_int, rel, tool_failed, warn

_LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,63}")
_EMAIL_LINE_RE = re.compile(r"^\[(?P<email>[^\[\]\s<>]{3,320})\] obtained from (?P<src>.{1,80})$")
_REPORT_START = re.compile(r'^\{\s*"repositories"\s*:', re.M)
_MAX_REPORT = 20_000_000
_MAX_LINES = 40  # per rtype kept in attrs
_PROFILE_SRC = "the user's profile."
_PROFILE_LINE_RE = re.compile(r"obtained from (?:the user's |the )profile\.$")  # self-published data
_REDACTED = "[redacted e-mail]"


def repo_from_url(url: str) -> tuple[str, str] | None:
    """``https://github.com/owner/repo(.git)(/)`` -> (owner, repo); None for anything else."""
    p = urlsplit(url)
    if (p.hostname or "").lower() not in ("github.com", "www.github.com") or p.query:
        return None
    parts = [x for x in p.path.split("/") if x]
    if len(parts) != 2:
        return None
    owner, repo = parts[0], parts[1].removesuffix(".git")
    if not _LOGIN_RE.match(owner) or not _REPO_RE.match(repo) or repo in (".", ".."):
        return None
    return owner, repo


def extract_reports(stdout: str) -> list[dict[str, Any]]:
    """JSON report objects printed by gitxray after its banner."""
    out: list[dict[str, Any]] = []
    dec = json.JSONDecoder()
    for m in _REPORT_START.finditer(stdout[:_MAX_REPORT]):
        try:
            obj, _ = dec.raw_decode(stdout, m.start())
        except (ValueError, RecursionError):
            continue
        if isinstance(obj, dict):
            out.append(obj)
        if len(out) >= 10:
            break
    return out


def _results(d: Any) -> dict[str, list[str]]:
    """``{rtype: [line, ...]}`` with string lines only, bounded."""
    res: dict[str, list[str]] = {}
    for k, v in first(list(as_dict(d).items()), 100):
        if not isinstance(k, str):
            continue
        lines = [clip(x, 1000) for x in as_list(v, 2000) if isinstance(x, str)]
        if lines:
            res[clip(k, 50)] = lines
    return res


def _redact(results: dict[str, list[str]]) -> dict[str, list[str]]:
    """Remove e-mail addresses except in lines gitxray says came from the user's own profile."""
    red: dict[str, list[str]] = {}
    for k, lines in results.items():
        red[k] = [line if _PROFILE_LINE_RE.search(line) else _EMAIL_RE.sub(_REDACTED, line) for line in lines]
    return red


def _emails(results: dict[str, list[str]]) -> list[tuple[str, str]]:
    """(email, source) from gitxray's ``emails`` lines."""
    out = []
    for line in results.get("emails", []):
        m = _EMAIL_LINE_RE.match(line)
        if m and _EMAIL_RE.fullmatch(m.group("email")):
            e = m.group("email").lower()
            if not e.endswith(("@users.noreply.github.com", "noreply@github.com")):
                out.append((e, m.group("src")))
    return out


class GitXray(Module):
    name = "person.gitxray"
    title = "gitxray repository contributors"
    title_ko = "gitxray 저장소 기여자"
    description = (
        "Contributors of a public GitHub repository and gitxray's findings about them "
        "(profile data, key/signature anomalies, commit timing). Unauthenticated GitHub API; "
        "commit-derived e-mail addresses redacted unless enabled."
    )
    description_ko = (
        "공개 GitHub 저장소의 기여자와 특이점(프로필, 키와 서명, 커밋 시각)을 gitxray로 조사합니다. "
        "커밋에서 나온 이메일은 설정하지 않으면 가립니다."
    )
    category = "person"
    input_types = frozenset({"url"})
    output_types = frozenset({"account", "email", "url"})
    level = "passive"
    hosts = ()  # api.github.com is contacted by the sandboxed tool, not by ctx.http
    requires_bins = ("gitxray",)
    timeout = 900.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        target = repo_from_url(entity.value)
        if target is None:
            yield info("gitxray: not a https://github.com/<owner>/<repo> URL, nothing asked",
                       "not_a_name_there")
            return
        owner, repo = target
        repo_url = f"https://github.com/{owner}/{repo}"
        keep_emails = opt(ctx, n, "include_commit_emails", False) is True
        t = opt_int(ctx, n, "timeout", 840, 60, 840)
        argv = ["gitxray", "--shush", "-outformat", "json", f"--repository={repo_url}"]
        res = await ctx.run_bin(argv, timeout=t, network=True)
        out = res.stdout[:_MAX_REPORT].decode("utf-8", errors="replace")
        reports = extract_reports(out)
        if not reports:
            if res.timed_out:
                raise ModuleError(
                    "gitxray timed out before writing its report (GitHub's unauthenticated rate "
                    "limit is 60 requests/hour; try a smaller repository later)",
                    code="rate_limited" if "rate limit reached" in out.lower() else "timeout",
                )
            raise tool_failed("gitxray", res)
        if res.timed_out:
            yield warn("gitxray timed out; partial results", "partial")

        repos = []
        for rep in reports:
            for r in as_list(as_dict(rep).get("repositories"), 10):
                r = as_dict(r)
                contributors = []
                for c in as_list(r.get("contributors"), 500):
                    c = as_dict(c)
                    login = c.get("name")
                    if isinstance(login, str) and _LOGIN_RE.match(login):
                        contributors.append((login, _results(c.get("results"))))
                anon = [_results(a) for a in as_list(r.get("anonymous_contributors"), 500)]
                repos.append((_results(r.get("results")), contributors, anon))

        # Evidence: the parsed report (redacted unless commit e-mails were enabled).
        doc = {
            "tool": "gitxray",
            "repository": repo_url,
            "emails_redacted": not keep_emails,
            "repositories": [
                {
                    "results": res_ if keep_emails else _redact(res_),
                    "contributors": [
                        {"name": lg, "results": cr if keep_emails else _redact(cr)} for lg, cr in contr
                    ],
                    "anonymous_contributors": [a if keep_emails else _redact(a) for a in anon]
                    if keep_emails
                    else len(anon),
                }
                for res_, contr, anon in repos
            ],
        }
        ev = await ctx.save_evidence(
            json.dumps(doc, ensure_ascii=False).encode(),
            url=repo_url,
            content_type="application/json",
            note=f"{n}: gitxray report" + ("" if keep_emails else " (commit-derived e-mails redacted)"),
        )
        yield ev

        for res_, contr, anon in repos:
            shown = res_ if keep_emails else _redact(res_)
            upd = mk(
                "url",
                entity.value,
                n,
                gitxray={
                    "repository": repo_url,
                    "contributors": len(contr),
                    "anonymous_contributors": len(anon),
                    "findings": {k: first(v, _MAX_LINES) for k, v in shown.items()},
                    "emails_redacted": not keep_emails,
                    "evidence": ev.sha256,
                },
            )
            src = upd or entity
            if upd:
                yield upd
            for login, cres in contr:
                acc = account(
                    n,
                    f"https://github.com/{login}",
                    "GitHub",
                    login,
                    evidence=ev.sha256,
                    gitxray_findings={
                        k: first(v, _MAX_LINES) for k, v in (cres if keep_emails else _redact(cres)).items()
                    },
                )
                if acc is None:
                    continue
                yield acc
                yield rel(src, acc, "mentions", n, role="contributor", via="gitxray")
                for email, where in _emails(cres):
                    from_profile = where == _PROFILE_SRC
                    if not (from_profile or keep_emails):
                        continue
                    e = mk("email", email, n, evidence=ev.sha256, gitxray_source=clip(where, 80))
                    if e is None:
                        continue
                    yield e
                    if from_profile or where.startswith("commit author"):
                        yield rel(e, acc, "has_account", n, via="gitxray", source_detail=clip(where, 80))
                    else:
                        yield rel(acc, e, "mentions", n, via="gitxray", source_detail=clip(where, 80))
            if keep_emails:
                for a in anon:
                    for email, where in _emails(a):
                        e = mk(
                            "email",
                            email,
                            n,
                            evidence=ev.sha256,
                            gitxray_source=clip(where, 80),
                            github_account=False,
                        )
                        if e is not None:
                            yield e
                            yield rel(src, e, "mentions", n, role="anonymous-contributor", via="gitxray")
