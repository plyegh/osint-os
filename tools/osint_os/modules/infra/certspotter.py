"""infra.certspotter — Cert Spotter CT issuance API (passive).

``GET https://api.certspotter.com/v1/issuances?domain=<d>&include_subdomains=true
&expand=dns_names&expand=issuer`` — works without a key (low hourly quota); an optional key
from the keyring (``certspotter_api_key``) is sent as a Bearer token. Paginates with ``after=<id>``.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from urllib.parse import urlencode

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._certs import on_certificate, others, sites, told
from ._common import as_dict, as_list, fetch_json, first, info, is_subdomain, mk, opt_int, rel, s, warn

API = "https://api.certspotter.com/v1/issuances"
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")


class CertSpotter(Module):
    name = "infra.certspotter"
    title = "Cert Spotter CT issuances"
    title_ko = "Cert Spotter 인증서 발급 기록"
    description = "Certificates and sub-domains for a domain from SSLMate Cert Spotter (CT logs)."
    description_ko = "SSLMate Cert Spotter(CT 로그)에서 도메인의 인증서와 하위 도메인을 찾아요."
    category = "infra"
    input_types = frozenset({"domain"})
    output_types = frozenset({"domain", "certificate"})
    level = "passive"
    hosts = ("api.certspotter.com",)
    requires_secrets = ()  # optional: certspotter_api_key
    rate_per_host = 0.5
    timeout = 120.0
    catalog_refs = ()
    history = True
    probe = ("domain", "iana.org")  # always has a valid certificate, which every CT log shows

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        certs: dict[str, set[str]] = {}
        async for x in self._read(ctx, entity, certs):
            yield x
        if found := others(certs, entity.value):
            if dom := mk("domain", entity.value, self.name, certspotter=found):
                yield dom
            yield told("certspotter", found)

    async def _read(self, ctx: Context, entity: Entity, certs: dict[str, set[str]]) -> AsyncIterator[Finding]:
        """``certs`` is filled with the sites on each certificate."""
        n = self.name
        dom = entity.value
        pages = opt_int(ctx, n, "max_pages", 3, 1, 20)
        key = ctx.secret("certspotter_api_key")
        headers = {"Authorization": f"Bearer {key}"} if key else None
        after: str | None = None
        seen_subs: set[str] = set()
        seen_certs: set[str] = set()
        for _ in range(pages):
            q = [
                ("domain", dom),
                ("include_subdomains", "true"),
                ("expand", "dns_names"),
                ("expand", "issuer"),
            ]
            if after:
                q.append(("after", after))
            try:
                f = await fetch_json(
                    ctx, f"{API}?{urlencode(q)}", what="certspotter", headers=headers, max_bytes=10_000_000
                )
            except ModuleError as e:
                if after is None:
                    raise
                yield warn(f"certspotter: stopped paging: {e}", "partial")
                return
            if f is None:
                return
            yield f.evidence
            ev = f.evidence.sha256
            if not isinstance(f.data, list):
                raise ModuleError("certspotter: unexpected response shape")
            batch = as_list(f.data, 1000)
            if not batch:
                return
            for it in batch:
                it = as_dict(it)
                iid = s(it.get("id"), 40)
                if iid and iid.isdigit():
                    after = iid
                names = []
                listed = as_list(it.get("dns_names"), 1000)
                for raw in listed:
                    d = mk("domain", raw, n, evidence=ev) if isinstance(raw, str) else None
                    if d is None or not is_subdomain(d.value, dom):
                        continue
                    names.append(d)
                    if d.value not in seen_subs:
                        seen_subs.add(d.value)
                        yield d
                        if d.value != dom:
                            yield rel(d, entity, "subdomain_of", n)
                fp = s(it.get("cert_sha256"), 64) or s(it.get("tbs_sha256"), 64)
                if not fp or not names or not _HEX64.fullmatch(fp):
                    continue
                cert = mk(
                    "certificate",
                    f"sha256:{fp.lower()}",
                    n,
                    evidence=ev,
                    issuer=s(as_dict(it.get("issuer")).get("name"), 300)
                    or s(as_dict(it.get("issuer")).get("friendly_name"), 300),
                    not_before=s(it.get("not_before"), 40),
                    not_after=s(it.get("not_after"), 40),
                    revoked=it.get("revoked") if isinstance(it.get("revoked"), bool) else None,
                    **on_certificate(listed, n),
                    url=f"https://crt.sh/?sha256={fp.lower()}",
                )
                if cert is None or cert.value in seen_certs:
                    continue
                seen_certs.add(cert.value)
                certs[cert.value] = sites(cert.attrs["names"], n)
                yield cert
                for d in first(names, 100):
                    yield rel(cert, d, "issued_for", n)
            if len(batch) < 2:
                return
        yield info(f"certspotter: read {pages} pages, there may be more (setting modules.{n}.max_pages)",
                   "partial")
