"""infra.otx_pdns — passive DNS history from AlienVault OTX (passive, no key needed).

``GET https://otx.alienvault.com/api/v1/indicators/{domain|IPv4|IPv6}/<v>/passive_dns``
An optional key from the keyring (``otx_api_key``) is sent as ``X-OTX-API-KEY``.
"""

from __future__ import annotations

import ipaddress
from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import as_dict, as_list, fetch_json, is_subdomain, mk, not_sent, opt_int, public_net, rel, s

API = "https://otx.alienvault.com/api/v1/indicators"


class OtxPassiveDns(Module):
    name = "infra.otx_pdns"
    title = "AlienVault OTX passive DNS"
    title_ko = "AlienVault OTX 과거 DNS 기록"
    description = "Historic hostname <-> IP resolutions for a domain or IP from AlienVault OTX."
    description_ko = "AlienVault OTX에서 도메인이나 IP의 과거 호스트 이름과 IP 연결 기록을 찾습니다."
    category = "infra"
    input_types = frozenset({"domain", "ip"})
    output_types = frozenset({"domain", "ip", "asn"})
    level = "passive"
    hosts = ("otx.alienvault.com",)
    rate_per_host = 1.0
    timeout = 90.0
    catalog_refs = ()
    history = True
    probe = ("domain", "iana.org")  # in passive DNS for as long as there has been any

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        if entity.type == "domain":
            kind = "domain"
        elif public_net(entity.value) is None:
            yield not_sent("otx")
            return
        else:
            kind = "IPv4" if ipaddress.ip_address(entity.value).version == 4 else "IPv6"
        cap = opt_int(ctx, n, "max_records", 1000, 1, 10000)
        key = ctx.secret("otx_api_key")
        headers = {"X-OTX-API-KEY": key} if key else None
        f = await fetch_json(
            ctx,
            f"{API}/{kind}/{entity.value}/passive_dns",
            what="otx passive dns",
            headers=headers,
            max_bytes=20_000_000,
            timeout=60.0,
        )
        if f is None:
            return
        yield f.evidence
        ev = f.evidence.sha256
        data = as_dict(f.data)
        if "passive_dns" not in data:
            raise ModuleError("otx: unexpected response shape")
        seen: set[str] = set()
        for rec in as_list(data.get("passive_dns"), cap):
            rec = as_dict(rec)
            rtype = (s(rec.get("record_type"), 10) or "").upper()
            host = mk("domain", rec.get("hostname"), n, evidence=ev)
            if host is None:
                continue
            if entity.type == "domain" and not is_subdomain(host.value, entity.value):
                continue
            first, last = s(rec.get("first"), 40), s(rec.get("last"), 40)
            if rtype in ("A", "AAAA"):
                dst = mk("ip", rec.get("address"), n, evidence=ev)
                kind_rel = "resolves_to"
            elif rtype == "CNAME":
                dst = mk("domain", rec.get("address"), n, evidence=ev)
                kind_rel = "links_to"
            else:
                continue
            if dst is None:
                continue
            for e in (host, dst):
                if e.id not in seen:
                    seen.add(e.id)
                    yield e
            if entity.type == "domain" and host.value != entity.value and host.id + "|sub" not in seen:
                seen.add(host.id + "|sub")
                yield rel(host, entity, "subdomain_of", n, via="otx")
            yield rel(host, dst, kind_rel, n, via="otx-pdns", rdtype=rtype, first_seen=first, last_seen=last)
            if dst.type == "ip":
                asn_raw = s(rec.get("asn"), 200) or ""
                parts = asn_raw.split(None, 1)
                asn = mk("asn", parts[0], n, name=parts[1] if len(parts) > 1 else None) if parts else None
                if asn is not None:
                    if asn.id not in seen:
                        seen.add(asn.id)
                        yield asn
                    yield rel(dst, asn, "belongs_to", n, via="otx")
