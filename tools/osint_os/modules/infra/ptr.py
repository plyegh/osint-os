"""infra.ptr — reverse DNS (PTR) for an IP, with forward-confirmation (FCrDNS) (passive)."""

from __future__ import annotations

import ipaddress
from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, Module
from ._common import mk, rel


class ReverseDns(Module):
    name = "infra.ptr"
    title = "Reverse DNS (PTR)"
    description = "PTR names for an IP; each name is forward-resolved to flag forward-confirmed rDNS."
    category = "infra"
    input_types = frozenset({"ip"})
    output_types = frozenset({"domain"})
    level = "passive"
    hosts = ()
    timeout = 30.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        addr = ipaddress.ip_address(entity.value)
        rdtype = "A" if addr.version == 4 else "AAAA"
        for rd in (await ctx.dns.resolve(addr.reverse_pointer, "PTR"))[:20]:
            d = mk("domain", rd, n)
            if d is None:
                continue
            fwd = {
                str(ipaddress.ip_address(x))
                for x in (await ctx.dns.resolve(d.value, rdtype))[:50]
                if _is_ip(x)
            }
            confirmed = entity.value in fwd
            d.attrs["ptr_for"] = entity.value
            d.attrs["fcrdns"] = confirmed
            yield d
            yield rel(d, entity, "resolves_to", n, via="ptr", forward_confirmed=confirmed)


def _is_ip(x: str) -> bool:
    try:
        ipaddress.ip_address(x)
        return True
    except ValueError:
        return False
