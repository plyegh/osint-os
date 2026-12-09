"""infra.asn — IP -> origin ASN / announced prefix via Team Cymru's DNS service (passive).

* IPv4 ``d.c.b.a.origin.asn.cymru.com TXT`` -> ``"ASN [ASN..] | prefix | CC | registry | date"``
* IPv6 nibble-reversed name under ``origin6.asn.cymru.com``
* ``AS<n>.asn.cymru.com TXT`` -> ``"ASN | CC | registry | date | AS-NAME, CC"``
Queries go through the runtime resolver (ctx.dns); no HTTP.
"""

from __future__ import annotations

import ipaddress
from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, Module
from ._common import clip, mk, rel, txt_join


def origin_name(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        return ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    nibbles = addr.exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"


def _fields(txt: str, n: int) -> list[str] | None:
    parts = [p.strip() for p in txt_join(txt).split("|")]
    return parts if len(parts) >= n else None


class CymruAsn(Module):
    name = "infra.asn"
    title = "ASN lookup (Team Cymru)"
    description = "Origin ASN, announced prefix, country and AS name for an IP via Team Cymru DNS."
    category = "infra"
    input_types = frozenset({"ip", "asn"})
    output_types = frozenset({"asn", "netblock"})
    level = "passive"
    hosts = ()
    timeout = 30.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        asns: list[str] = []
        if entity.type == "ip":
            if not ipaddress.ip_address(entity.value).is_global:
                return
            for txt in (await ctx.dns.resolve(origin_name(entity.value), "TXT"))[:10]:
                f = _fields(txt, 5)
                if not f:
                    continue
                nb = mk(
                    "netblock",
                    f[1],
                    n,
                    country=clip(f[2], 10) or None,
                    registry=clip(f[3], 20) or None,
                    allocated=clip(f[4], 20) or None,
                    via="team-cymru",
                )
                if nb is None:
                    continue
                yield nb
                yield rel(entity, nb, "belongs_to", n)
                for a in f[0].split()[:5]:
                    asn = mk("asn", a, n)
                    if asn:
                        yield asn
                        yield rel(nb, asn, "belongs_to", n)
                        asns.append(asn.value)
        else:
            asns.append(entity.value)

        for a in dict.fromkeys(asns):
            for txt in (await ctx.dns.resolve(f"{a}.asn.cymru.com", "TXT"))[:1]:
                f = _fields(txt, 5)
                if not f:
                    continue
                desc = clip("|".join(f[4:]), 300).strip()
                asn = mk(
                    "asn",
                    a,
                    n,
                    name=desc or None,
                    country=clip(f[1], 10) or None,
                    registry=clip(f[2], 20) or None,
                    allocated=clip(f[3], 20) or None,
                )
                if asn:
                    yield asn
