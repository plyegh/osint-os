"""person.maigret — wrapper around the ``maigret`` username search.

maigret prints one ``[+] <Site>: <profile URL>`` line per found account on stdout, which we
parse (its file reports are written into the sandbox workdir, which ``Context.run_bin`` does
not hand back). argv is built from a normalised ``username`` entity (``[\\w.-]{1,64}``, never
starting with '-' — re-checked by ``safe_arg``) placed after ``--``.

Pinned 0.6.7 via installer/tools.lock.json; flags and console format re-verified against the
pinned wheel's ``maigret.py`` / ``notify.py``, sha256 70ab6801…:
``maigret --no-color --no-progressbar --no-recursion --no-extracting --no-autoupdate
--top-sites N --timeout T --retries 0 -- <user>`` — no recursive search, no page-content
extraction, no site-database download at run time. Found lines are ``[+] Site: URL`` and, for
keyword matches, ``[++] Site: URL``; extracted ids follow as indented tree lines (ignored).

maigret exits 0 when no site could be reached, and says so in ``Too many errors of type "…" (N%)``
lines (``errors.py notify_about_errors``). Those are read here: no account and at least half of
the checks failed is an error, fewer failures are a warning.

It only requests public profile URLs (like a visitor); no logins, no credentials.
"""

from __future__ import annotations

import os
import re
from collections.abc import AsyncIterator
from pathlib import Path

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._accounts import account, parse_found_lines
from ._common import clip, opt_int, rel, safe_arg, strip_ansi, tool_error_code, tool_failed, warn

MAIGRET_PACK_DB = "/var/lib/osint-os/datapack/current/maigret/data.json"
MAX_FAILED = 50.0  # percent of failed site checks above which "no account" means nothing
_FAILED_RE = re.compile(
    r'^\[!\] Too many errors of type "([^"\n]{1,80})" \((\d{1,3}(?:\.\d+)?)%\)', re.MULTILINE)


def failed_checks(text: str) -> list[tuple[str, float]]:
    """``[(error type, percent of all site checks)]`` as reported by maigret, largest first."""
    return sorted(((m[1], float(m[2])) for m in _FAILED_RE.finditer(strip_ansi(text))), key=lambda x: -x[1])


class Maigret(Module):
    name = "person.maigret"
    title = "Maigret username search"
    title_ko = "Maigret 사용자 이름 검색"
    description = "Accounts with this username on the top-N sites of Maigret's database (no recursion)."
    description_ko = "Maigret 목록의 상위 사이트에서 이 사용자 이름의 계정을 찾습니다(재귀 검색 안 함)."
    category = "person"
    input_types = frozenset({"username"})
    output_types = frozenset({"account"})
    level = "passive"
    resolves_target = True  # some sites have the name as a host: <name>.example.com
    hosts = ()  # profile sites are contacted by the sandboxed tool, not by ctx.http
    requires_bins = ("maigret",)
    timeout = 900.0
    catalog_refs = ()
    history = True

    def argv(self, ctx: Context, user: str) -> list[str]:
        top = opt_int(ctx, self.name, "top_sites", 500, 10, 3000)
        t = opt_int(ctx, self.name, "timeout", 20, 5, 60)
        return [
            "maigret",
            "--no-color",
            "--no-progressbar",
            "--no-recursion",
            "--no-extracting",
            "--no-autoupdate",
            "--top-sites",
            str(top),
            "--timeout",
            str(t),
            "--retries",
            "0",
            *_pack_db_args(),
            "--",
            user,
        ]

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        user = safe_arg(entity.value)
        res = await ctx.run_bin(self.argv(ctx, user), timeout=self.timeout - 60, network=True)
        text = res.stdout.decode("utf-8", errors="replace")
        found = parse_found_lines(text)
        failed = failed_checks(text)
        percent = sum(p for _, p in failed)
        if not found:
            if res.timed_out or res.returncode != 0 or not res.stdout:
                raise tool_failed("maigret", res)
            if percent >= MAX_FAILED:
                raise ModuleError(f"maigret: {percent:.0f}% of the site checks failed "
                                  f"({clip(failed[0][0], 80)}), so no account found means nothing",
                                  code=tool_error_code(failed[0][0]))
        if res.timed_out:
            yield warn("maigret timed out; partial results", "partial")
        if failed:
            yield warn(f"maigret: {percent:.0f}% of the site checks failed "
                       f"({', '.join(clip(t, 80) for t, _ in failed[:5])}); accounts may be missing")
        ev = await ctx.save_evidence(res.stdout, content_type="text/plain", note=f"{n}: stdout")
        yield ev
        for site, url in found:
            acc = account(n, url, site, user, evidence=ev.sha256, found_by="maigret", confidence="unverified")
            if acc is None:
                continue
            yield acc
            yield rel(entity, acc, "has_account", n, site=acc.attrs.get("site"), via="maigret")


def _pack_db_args() -> list[str]:
    """Use the signed data pack's maigret site DB when one is installed (osint-update --data)."""
    pack = Path(MAIGRET_PACK_DB)
    if pack.is_file():
        return ["--db", os.path.realpath(pack)]
    return []
