"""infra.subfinder — wrapper for ProjectDiscovery ``subfinder`` (Kali package, passive sources only).

argv (verified against subfinder v2.17.0 README; Kali ships 2.17.0)::

    subfinder -silent -oJ -cs -duc -nc -timeout 30 -max-time <m> -config config.yaml
              -pc provider-config.yaml -d <domain>

``-oJ`` prints one JSON object per line on stdout (``{"host","input","source"}``; with ``-cs``
``"sources": [...]``). We never pass ``-nW``/``-active``/``-r`` (those resolve the target's names) nor
``-all``. ``<domain>`` is a normalised domain entity (cannot start with '-'); subfinder's flag
parser (goflags) gives no portable ``--`` terminator, so ``safe_arg`` is the guard.
Empty config files are provided in the sandbox workdir so subfinder never reads/writes $HOME.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import as_list, is_subdomain, mk, opt_int, rel, s, safe_arg, warn

MAX_LINES = 50_000


class Subfinder(Module):
    name = "infra.subfinder"
    title = "subfinder (passive sub-domain sources)"
    description = "Sub-domains of a domain from subfinder's passive sources (CT logs, archives, APIs)."
    category = "infra"
    input_types = frozenset({"domain"})
    output_types = frozenset({"domain"})
    level = "passive"
    hosts = ()  # contacted by the sandboxed binary (network=True), not by ctx.http
    requires_bins = ("subfinder",)
    timeout = 420.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        dom = safe_arg(entity.value)
        max_min = opt_int(ctx, n, "max_time_minutes", 5, 1, 6)
        argv = [
            "subfinder",
            "-silent",
            "-oJ",
            "-cs",
            "-duc",
            "-nc",
            "-timeout",
            "30",
            "-max-time",
            str(max_min),
            "-config",
            "config.yaml",
            "-pc",
            "provider-config.yaml",
            "-d",
            dom,
        ]
        res = await ctx.run_bin(
            argv,
            timeout=max_min * 60 + 60,
            network=True,
            workdir_files={"config.yaml": b"", "provider-config.yaml": b""},
        )
        if res.timed_out:
            yield warn("subfinder timed out; partial results")
        if res.returncode != 0 and not res.stdout:
            raise ModuleError(
                f"subfinder failed (exit {res.returncode}): {res.stderr[-300:].decode('utf-8', 'replace')}"
            )
        ev = await ctx.save_evidence(res.stdout, content_type="application/x-ndjson", note=f"{n}: stdout")
        yield ev
        found: dict[str, set[str]] = {}
        for line in res.stdout.splitlines()[:MAX_LINES]:
            line = line.strip()
            if not line or len(line) > 8192:
                continue
            try:
                obj = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if not isinstance(obj, dict):
                continue
            host = s(obj.get("host"), 300)
            d = mk("domain", host, n) if host else None
            if d is None or not is_subdomain(d.value, dom):
                continue
            srcs = found.setdefault(d.value, set())
            for src in as_list(obj.get("sources"), 50) + [obj.get("source")]:
                v = s(src, 50)
                if v:
                    srcs.add(v)
        for host, srcs in sorted(found.items()):
            d = mk("domain", host, n, evidence=ev.sha256, subfinder_sources=sorted(srcs) or None)
            if d is None:
                continue
            yield d
            if d.value != dom:
                yield rel(d, entity, "subdomain_of", n, via="subfinder")
