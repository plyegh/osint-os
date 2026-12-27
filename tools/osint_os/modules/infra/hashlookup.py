"""infra.hashlookup — CIRCL hashlookup known-file lookup for MD5 / SHA-1 / SHA-256 (passive).

``GET https://hashlookup.circl.lu/lookup/{md5|sha1|sha256}/<HEX>`` (format per the
hashlookup-server README / OpenAPI): 200 + JSON record when the hash is in one of the
known-file databases (NIST NSRL, distribution packages, ...), 404 when it is not, 400 for a
malformed value. This is a *known-good / known-file* reference set, **not** a breach or leak
database (policy §6). Note for analysts: the queried hash is disclosed to CIRCL.

Other hash lengths (SHA-224/384/512, short prefixes) are not supported by the service and are
skipped with an info message.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import _check_status as check_status
from ._common import as_dict, as_list, info, loads, mk, rel, s

API = "https://hashlookup.circl.lu/lookup"
_ALGO = {32: "md5", 40: "sha1", 64: "sha256"}
# record key -> (algorithm, expected hex length) for sibling hashes of the same file
_SIBLINGS = {"MD5": ("md5", 32), "SHA-1": ("sha1", 40), "SHA-256": ("sha256", 64)}
MAX_RELATIVES = 15


def _hex(v: Any, length: int) -> str | None:
    x = s(v, length + 1)
    if x and len(x) == length and all(c in "0123456789abcdefABCDEF" for c in x):
        return x.lower()
    return None


def _summary(rec: dict[str, Any]) -> dict[str, Any]:
    prod = as_dict(rec.get("ProductCode"))
    osc = as_dict(rec.get("OpSystemCode"))
    trust = rec.get("hashlookup:trust")
    out: dict[str, Any] = {
        "known": True,
        "file_name": s(rec.get("FileName"), 300),
        "file_size": s(rec.get("FileSize"), 20),
        "mimetype": s(rec.get("mimetype"), 100),
        "package": s(rec.get("PackageName"), 200),
        "package_version": s(rec.get("PackageVersion"), 100),
        "product": s(prod.get("ProductName"), 200),
        "product_version": s(prod.get("ProductVersion"), 100),
        "application_type": s(prod.get("ApplicationType"), 100),
        "os": s(osc.get("OpSystemName"), 100),
        "source": s(rec.get("source"), 100),
        "db": s(rec.get("db"), 100),
        "trust": trust if isinstance(trust, int) and not isinstance(trust, bool) else None,
        "known_malicious": s(rec.get("KnownMalicious"), 200),
        "parent_total": rec.get("hashlookup:parent-total")
        if isinstance(rec.get("hashlookup:parent-total"), int)
        else None,
        "children_total": rec.get("hashlookup:children-total")
        if isinstance(rec.get("hashlookup:children-total"), int)
        else None,
    }
    for key in ("parents", "children"):
        rel_list = []
        for p in as_list(rec.get(key), 10_000)[:MAX_RELATIVES]:      # the total is stored beside it
            p = as_dict(p)
            sha1 = _hex(p.get("SHA-1"), 40)
            if sha1:
                rel_list.append({"sha1": sha1, "file_name": s(p.get("FileName"), 200)})
        out[key] = rel_list or None
    return {k: v for k, v in out.items() if v is not None}


class Hashlookup(Module):
    name = "infra.hashlookup"
    title = "CIRCL hashlookup (known files)"
    title_ko = "CIRCL hashlookup (알려진 파일)"
    description = (
        "Looks up an MD5/SHA-1/SHA-256 in CIRCL hashlookup's known-file databases (NSRL, OS packages); "
        "not a breach database. The hash is disclosed to CIRCL."
    )
    description_ko = (
        "해시를 CIRCL의 알려진 파일 목록(NSRL, OS 패키지)에서 찾아요. 유출 자료 조회가 아니며, "
        "해시가 CIRCL에 전달됩니다."
    )
    category = "infra"
    input_types = frozenset({"hash"})
    output_types = frozenset({"hash"})
    level = "passive"
    hosts = ("hashlookup.circl.lu",)
    rate_per_host = 1.0
    timeout = 60.0
    catalog_refs = ()
    # only the first few are kept; the totals beside them are compared
    volatile_attrs = ("hashlookup.parents", "hashlookup.children")
    # SHA-1 of an empty file, which is in every operating system
    probe = ("hash", "da39a3ee5e6b4b0d3255bfef95601890afd80709")

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        h = entity.value
        algo = _ALGO.get(len(h))
        if algo is None:
            yield info(f"hashlookup: only MD5/SHA-1/SHA-256 are supported (got {len(h)} hex chars), "
                       "nothing asked", "not_a_name_there")
            return
        resp = await ctx.http.get(
            f"{API}/{algo}/{h.upper()}",
            headers={"Accept": "application/json"},
            max_bytes=2_000_000,
            timeout=30.0,
        )
        if resp.status == 400:
            raise ModuleError("hashlookup: the service rejected the hash format", code="bad_input")
        if resp.status == 404:
            yield info(f"hashlookup: {algo} not in any known-file database", "no_result")
            upd = mk("hash", h, n, algorithm=algo, hashlookup={"known": False})
            if upd:
                yield upd
            return
        check_status(resp, "hashlookup")
        if resp.truncated:
            raise ModuleError("hashlookup: response exceeded the size limit")
        ev_obj = await ctx.save_evidence(
            resp.content, url=resp.url, content_type="application/json", note=f"{n}: {algo} record"
        )
        yield ev_obj
        ev = ev_obj.sha256
        rec = as_dict(loads(resp.content, "hashlookup"))
        if not rec:
            raise ModuleError("hashlookup: unexpected response shape")
        summary = _summary(rec)
        main = mk("hash", h, n, evidence=ev, algorithm=algo, hashlookup=summary)
        if main is None:
            return
        yield main
        for key, (alg, length) in _SIBLINGS.items():
            sib = _hex(rec.get(key), length)
            if not sib or sib == h:
                continue
            other = mk("hash", sib, n, evidence=ev, algorithm=alg, hashlookup=summary)
            if other:
                yield other
                yield rel(main, other, "same_as", n, via="hashlookup")
