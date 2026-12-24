"""infra.ptr — reverse DNS (PTR) for an IP, with forward-confirmation (FCrDNS) (passive)."""

from __future__ import annotations

import ipaddress
from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, Module
from ._common import Lookups, first, mk, not_sent, public_net, rel, warn


class ReverseDns(Module):
    name = "infra.ptr"
    title = "Reverse DNS (PTR)"
    title_ko = "역방향 DNS (PTR)"
    description = "PTR names for an IP; each name is forward-resolved to flag forward-confirmed rDNS."
    description_ko = "IP의 PTR 이름을 조회하고, 그 이름이 같은 IP로 다시 연결되는지 확인합니다."
    category = "infra"
    input_types = frozenset({"ip"})
    output_types = frozenset({"domain"})
    level = "passive"
    hosts = ()
    timeout = 30.0
    resolves_target = True  # reverse zones are often served by the address owner
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        addr = ipaddress.ip_address(entity.value)
        if public_net(entity.value) is None:
            yield not_sent("ptr")
            return
        look = Lookups(ctx)
        rdtype = "A" if addr.version == 4 else "AAAA"
        for rd in first(await ctx.dns.resolve(addr.reverse_pointer, "PTR"), 20):
            d = mk("domain", rd, n)
            if d is None:
                continue
            answers = await look(d.value, rdtype)
            d.attrs["ptr_for"] = entity.value
            confirmed: bool | None = None  # unknown: the forward lookup got no answer
            if answers is None:
                yield warn(f"{d.value}: forward lookup failed, so the PTR name is not confirmed or refuted",
                           "partial", ("fcrdns",))
            else:
                confirmed = entity.value in {str(ipaddress.ip_address(x)) for x in answers if _is_ip(x)}
                d.attrs["fcrdns"] = confirmed
            yield d
            yield rel(d, entity, "resolves_to", n, via="ptr", forward_confirmed=confirmed)


def _is_ip(x: str) -> bool:
    try:
        ipaddress.ip_address(x)
        return True
    except ValueError:
        return False
