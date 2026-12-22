"""person.maigret / person.sherlock — wrappers around the username-enumeration CLIs.

Both tools print one ``[+] <Site>: <profile URL>`` line per found account on stdout, which we
parse (their file reports are written into the sandbox workdir, which ``Context.run_bin`` does
not hand back). argv is built from a normalised ``username`` entity (``[\\w.-]{1,64}``, never
starting with '-' — re-checked by ``safe_arg``) placed after ``--``.

* maigret (pinned 0.6.7 via installer/tools.lock.json; flags and console format re-verified
  against the pinned wheel's ``maigret.py`` / ``notify.py``, sha256 70ab6801…):
  ``maigret --no-color --no-progressbar --no-recursion --no-extracting --no-autoupdate
  --top-sites N --timeout T --retries 0 -- <user>`` — no recursive search, no page-content
  extraction, no site-database download at run time. Found lines are ``[+] Site: URL`` and, for
  keyword matches, ``[++] Site: URL``; extracted ids follow as indented tree lines (ignored).
* sherlock (Kali 0.16.0, flags verified against v0.16.0 ``sherlock.py``):
  ``sherlock --no-color --print-found --local --no-txt --timeout T -- <user>`` — ``--local`` uses
  the packaged site list instead of downloading an unpinned data.json at run time.

Both only request public profile URLs (like a visitor); no logins, no credentials.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from pathlib import Path

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._accounts import account, parse_found_lines
from ._common import opt_int, rel, safe_arg, warn


class _UsernameTool(Module):
    category = "person"
    input_types = frozenset({"username"})
    output_types = frozenset({"account"})
    level = "passive"
    hosts = ()  # profile sites are contacted by the sandboxed tool, not by ctx.http
    timeout = 900.0
    bin: str = ""

    def argv(self, ctx: Context, user: str) -> list[str]:
        raise NotImplementedError

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        user = safe_arg(entity.value)
        res = await ctx.run_bin(self.argv(ctx, user), timeout=self.timeout - 60, network=True)
        if res.timed_out:
            yield warn(f"{self.bin} timed out; partial results")
        if res.returncode != 0 and not res.stdout:
            raise ModuleError(
                f"{self.bin} failed (exit {res.returncode}): {res.stderr[-300:].decode('utf-8', 'replace')}"
            )
        ev = await ctx.save_evidence(res.stdout, content_type="text/plain", note=f"{n}: stdout")
        yield ev
        for site, url in parse_found_lines(res.stdout.decode("utf-8", errors="replace")):
            acc = account(n, url, site, user, evidence=ev.sha256, found_by=self.bin, confidence="unverified")
            if acc is None:
                continue
            yield acc
            yield rel(entity, acc, "has_account", n, site=acc.attrs.get("site"), via=self.bin)


MAIGRET_PACK_DB = "/var/lib/osint-os/datapack/current/maigret/data.json"


class Maigret(_UsernameTool):
    name = "person.maigret"
    title = "Maigret username search"
    description = "Accounts with this username on the top-N sites of Maigret's database (no recursion)."
    requires_bins = ("maigret",)
    bin = "maigret"
    catalog_refs = ()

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


def _pack_db_args() -> list[str]:
    """Use the signed data pack's maigret site DB when one is installed (osint-update --data)."""
    pack = Path(MAIGRET_PACK_DB)
    if pack.is_file():
        return ["--db", os.path.realpath(pack)]
    return []


class Sherlock(_UsernameTool):
    name = "person.sherlock"
    title = "Sherlock username search"
    description = "Accounts with this username across Sherlock's site list (packaged list, --local)."
    requires_bins = ("sherlock",)
    bin = "sherlock"
    catalog_refs = ()

    def argv(self, ctx: Context, user: str) -> list[str]:
        t = opt_int(ctx, self.name, "timeout", 20, 5, 60)
        return [
            "sherlock",
            "--no-color",
            "--print-found",
            "--local",
            "--no-txt",
            "--timeout",
            str(t),
            "--",
            user,
        ]
