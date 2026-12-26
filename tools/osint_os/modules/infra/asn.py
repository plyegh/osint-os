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
from ._common import Lookups, clip, first, mk, not_sent, public_net, rel, txt_join, warn

NAMES = ("name", "country", "registry", "allocated")       # what the second lookup gives


def origin_name(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    addr = getattr(addr, "ipv4_mapped", None) or addr       # ::ffff:8.8.8.8
    if addr.version == 4:
        return ".".join(reversed(str(addr).split("."))) + ".origin.asn.cymru.com"
    nibbles = addr.exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"


def _fields(txt: str, n: int) -> list[str] | None:
    parts = [p.strip() for p in txt_join(txt).split("|")]
    return parts if len(parts) >= n else None


class CymruAsn(Module):
    name = "infra.asn"
    title = "ASN lookup (Team Cymru)"
    title_ko = "ASN 조회 (Team Cymru)"
    description = "Origin ASN, announced prefix, country and AS name for an IP via Team Cymru DNS."
    description_ko = "IP를 광고하는 ASN, 네트워크 대역, 국가, AS 이름을 Team Cymru DNS로 조회합니다."
    category = "infra"
    input_types = frozenset({"ip", "asn"})
    output_types = frozenset({"asn", "netblock"})
    level = "passive"
    hosts = ()
    timeout = 30.0
    catalog_refs = ()
    probe = ("ip", "8.8.8.8")  # Google's public resolver: announced by AS15169 all the time

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        look = Lookups(ctx)
        asns: list[str] = []
        if entity.type == "ip":
            if public_net(entity.value) is None:
                yield not_sent("asn")
                return
            for txt in await look(origin_name(entity.value), "TXT", 10) or []:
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
                for a in first(f[0].split(), 5):
                    asn = mk("asn", a, n)
                    if asn:
                        yield asn
                        yield rel(nb, asn, "belongs_to", n)
                        asns.append(asn.value)
        else:
            asns.append(entity.value)

        for a in dict.fromkeys(asns):
            for txt in await look(f"{a}.asn.cymru.com", "TXT", 1, NAMES) or []:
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
        look.check()
        if look.failed:
            yield warn(f"no answer for {', '.join(look.failed)}; AS names may be missing", "partial",
                       look.unknown())
