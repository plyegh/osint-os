"""infra.wayback — archived URLs for a domain from the Wayback Machine CDX API (passive).

``GET https://web.archive.org/cdx/search/cdx?url=<d>&matchType=domain&output=json
&fl=original,timestamp,mimetype,statuscode&collapse=urlkey&limit=<n>``
The first row of the JSON answer is the header.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from urllib.parse import urlsplit

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._busy import fetch
from ._common import info, is_subdomain, loads, mk, opt_int, rel, s

API = "https://web.archive.org/cdx/search/cdx"
_TS = re.compile(r"\d{14}")


class Wayback(Module):
    name = "infra.wayback"
    title = "Wayback Machine URLs"
    title_ko = "Wayback Machine 보관 URL"
    description = "Historic URLs (and the sub-domains they reveal) for a domain from the Wayback CDX API."
    description_ko = "Wayback Machine에 보관된 도메인의 과거 URL과 거기서 드러난 하위 도메인을 찾아요."
    category = "infra"
    input_types = frozenset({"domain"})
    output_types = frozenset({"url", "domain"})
    level = "passive"
    hosts = ("web.archive.org",)
    rate_per_host = 0.5
    timeout = 180.0
    catalog_refs = ()
    history = True
    probe = ("domain", "iana.org")  # archived since the 1990s

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        dom = entity.value
        limit = opt_int(ctx, n, "limit", 500, 1, 10000)
        params = {
            "url": dom,
            "matchType": "domain",
            "output": "json",
            "fl": "original,timestamp,mimetype,statuscode",
            "collapse": "urlkey",
            "limit": str(limit),
        }
        f = await fetch(ctx, API, what="wayback cdx", params=params, max_bytes=20_000_000, timeout=150.0)
        if f is None:       # only for a source that may answer 404
            raise ModuleError("wayback: no answer")
        if f.resp.truncated:
            raise ModuleError("wayback cdx: response exceeded the size limit")
        try:
            rows = loads(f.resp.content, "wayback cdx")
        except ModuleError as e:
            raise ModuleError(f"{e}; the source may be busy, try again later") from e
        yield f.evidence
        ev = f.evidence.sha256
        if not isinstance(rows, list):
            raise ModuleError("wayback: unexpected response shape")
        if rows and rows[0] != ["original", "timestamp", "mimetype", "statuscode"]:
            raise ModuleError("wayback: unexpected CDX header")
        if len(rows) < 2:       # nothing, or the header alone
            yield info("wayback: no archived address of this domain", "no_result")
            return
        hosts_seen: set[str] = set()
        count = 0
        for row in rows[1 : limit + 1]:
            if not isinstance(row, list) or len(row) != 4 or not all(isinstance(c, str) for c in row):
                continue
            original, ts, mime, status = row
            if not _TS.fullmatch(ts):
                continue
            u = mk(
                "url",
                original,
                n,
                evidence=ev,
                archived_first=ts,
                mimetype=s(mime, 100),
                archived_status=s(status, 5),
            )
            if u is None:
                continue
            host = urlsplit(u.value).hostname or ""
            if not is_subdomain(host, dom):
                continue
            snap = mk("url", f"https://web.archive.org/web/{ts}/{u.value}", n, evidence=ev, timestamp=ts)
            yield u
            if snap:
                yield snap
                yield rel(u, snap, "archived_as", n, timestamp=ts)
            hd = mk("domain", host, n)
            if hd:
                if hd.value not in hosts_seen:
                    hosts_seen.add(hd.value)
                    yield hd
                    if hd.value != dom:
                        yield rel(hd, entity, "subdomain_of", n, via="wayback")
                yield rel(u, hd, "hosted_on", n)
            count += 1
        if len(rows) > limit:
            yield info(f"wayback: the first {limit} addresses, there may be more (setting modules.{n}.limit)",
                       "partial")
            yield mk("domain", dom, n, wayback_truncated_at=limit) or entity
