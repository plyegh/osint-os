"""infra.urlscan — existing public urlscan.io scans for a domain (passive; we never submit scans).

``GET https://urlscan.io/api/v1/search/?q=domain:<d>&size=<n>``; optional key from the keyring
(``urlscan_api_key``) sent as ``API-Key`` header for a higher quota.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import as_dict, as_list, fetch_json, info, is_subdomain, mk, opt_int, rel, s

API = "https://urlscan.io/api/v1/search/"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


class Urlscan(Module):
    name = "infra.urlscan"
    title = "urlscan.io search"
    title_ko = "urlscan.io 검색"
    description = "Pages, IPs, ASNs and servers seen in public urlscan.io scans of a domain."
    description_ko = "urlscan.io의 공개 검사 기록에서 도메인의 페이지, IP, ASN, 서버를 찾아요."
    category = "infra"
    input_types = frozenset({"domain"})
    output_types = frozenset({"url", "domain", "ip", "asn", "technology"})
    level = "passive"
    hosts = ("urlscan.io",)
    rate_per_host = 0.5
    timeout = 60.0
    catalog_refs = ()
    volatile_attrs = ("scanned_at", "urlscan_report")
    history = True
    probe = ("domain", "example.com")  # scanned by somebody every day

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        dom = entity.value
        size = opt_int(ctx, n, "size", 100, 1, 1000)
        key = ctx.secret("urlscan_api_key")
        headers = {"API-Key": key} if key else None
        # dom is a normalised hostname ([a-z0-9_.-]) so it cannot break out of the query syntax
        f = await fetch_json(
            ctx,
            API,
            what="urlscan",
            params={"q": f"domain:{dom}", "size": str(size)},
            headers=headers,
            max_bytes=20_000_000,
        )
        if f is None:
            return
        yield f.evidence
        ev = f.evidence.sha256
        data = as_dict(f.data)
        if "results" not in data:
            raise ModuleError("urlscan: unexpected response shape")
        seen: set[str] = set()

        def once(e: Entity | None) -> Entity | None:
            if e is None or e.id in seen:
                return None
            seen.add(e.id)
            return e

        results = as_list(data.get("results"), size)
        # without a key, or with a free one, the search covers a limited time and the answer says so
        days = data.get("search_date_limit_days")
        if isinstance(days, int) and not isinstance(days, bool) and 0 < days <= 36_500:
            yield info(f"urlscan: only scans of the last {days} days were searched", "recent_only")
        if data.get("has_more") is True or len(results) >= size:
            yield info(f"urlscan: the newest {len(results)} scans, there may be more (modules.{n}.size)",
                       "partial")
        for r in results:
            r = as_dict(r)
            page, task = as_dict(r.get("page")), as_dict(r.get("task"))
            uid = s(r.get("_id"), 40) or s(task.get("uuid"), 40)
            report = f"https://urlscan.io/result/{uid}/" if uid and _UUID.fullmatch(uid) else None
            u = mk(
                "url",
                page.get("url"),
                n,
                evidence=ev,
                scanned_at=s(task.get("time"), 40),
                title=s(page.get("title"), 300),
                http_status=s(page.get("status"), 5),
                server=s(page.get("server"), 100),
                urlscan_report=report,
            )
            d = mk("domain", page.get("domain"), n, evidence=ev)
            if d is None or not is_subdomain(d.value, dom):
                continue
            if (x := once(d)) is not None:
                yield x
                if d.value != dom:
                    yield rel(d, entity, "subdomain_of", n, via="urlscan")
            if u is not None:
                yield u
                yield rel(u, d, "hosted_on", n)
            ip = mk("ip", page.get("ip"), n, evidence=ev, country=s(page.get("country"), 10))
            if ip is not None:
                if (x := once(ip)) is not None:
                    yield x
                yield rel(d, ip, "resolves_to", n, via="urlscan", seen=s(task.get("time"), 40))
                asn = mk("asn", page.get("asn"), n, name=s(page.get("asnname"), 200))
                if asn is not None:
                    if (x := once(asn)) is not None:
                        yield x
                    yield rel(ip, asn, "belongs_to", n, via="urlscan")
            server = s(page.get("server"), 100)
            if server:
                name, _, ver = server.split()[0].partition("/")
                t = mk("technology", name.strip(), n, kind="web-server")
                if t is not None:
                    if (x := once(t)) is not None:
                        yield x
                    yield rel(d, t, "uses_technology", n, via="urlscan", version=ver.strip()[:40] or None)
