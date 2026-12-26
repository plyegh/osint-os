"""infra.shodan_host — Shodan host record for an IP (passive; needs ``shodan_api_key``).

``GET https://api.shodan.io/shodan/host/<ip>?key=<key>`` (Shodan REST API, the same call
``shodan host <ip>`` makes). Answer: ``{"ip_str", "hostnames", "domains", "org", "isp", "asn",
"country_code", "city", "os", "ports", "vulns", "last_update", "data": [banner, ...]}``;
404 = no information for that IP; 401/403 = bad key / plan.

Why not wrap the ``shodan`` CLI (python3-shodan 1.31.0 in the image): it reads its key only
from ``~/.config/shodan/api_key`` (written by ``shodan init <key>``). ``ctx.run_bin`` gives every
run a fresh tmpfs HOME and a cleared environment, so the only way to hand the CLI the key would
be argv (world-readable via /proc and recorded by audit logging) — forbidden (CLAUDE.md rule 6).
Calling the API through ``ctx.http`` keeps the key in the keyring → request URL only:
it is never logged, never put in evidence metadata (the stored URL is redacted) and never in
findings. The module is skipped by the runtime when the key is not set.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import _check_status as check_status
from ._common import as_dict, as_list, first, info, loads, mk, not_sent, opt_int, public_net, rel, s

API = "https://api.shodan.io/shodan/host/"
MAX_SERVICES = 200


def _services(data: list[Any], cap: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for b in data:
        b = as_dict(b)
        port = b.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
            continue
        svc = {
            "port": port,
            "transport": s(b.get("transport"), 10),
            "product": s(b.get("product"), 100),
            "version": s(b.get("version"), 60),
            "cpe": [x for x in (s(c, 200) for c in as_list(b.get("cpe23") or b.get("cpe"), 10)) if x] or None,
            "timestamp": s(b.get("timestamp"), 40),
            "http_title": s(as_dict(b.get("http")).get("title"), 200),
            "tls_subject_cn": s(
                as_dict(as_dict(as_dict(b.get("ssl")).get("cert")).get("subject")).get("CN"), 200
            ),
        }
        out.append({k: v for k, v in svc.items() if v is not None})
    return first(out, cap)


class ShodanHost(Module):
    name = "infra.shodan_host"
    title = "Shodan host lookup"
    title_ko = "Shodan 호스트 조회"
    description = "Open ports, services, hostnames, ASN and Shodan-tagged CVEs for an IP (Shodan API key)."
    description_ko = (
        "IP의 열린 포트, 서비스, 호스트 이름, ASN, Shodan이 표시한 CVE를 조회합니다(Shodan API 키 "
        "필요)."
    )
    category = "infra"
    input_types = frozenset({"ip"})
    output_types = frozenset({"ip", "domain", "asn", "technology"})
    level = "passive"
    hosts = ("api.shodan.io",)
    requires_secrets = ("shodan_api_key",)
    rate_per_host = 1.0
    timeout = 60.0
    catalog_refs = ()
    volatile_attrs = ("shodan.last_update", "shodan.services.timestamp")
    probe = ("ip", "8.8.8.8")  # the example of Shodan's own documentation

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        if public_net(entity.value) is None:
            yield not_sent("shodan")
            return
        key = ctx.secret("shodan_api_key")
        if not key:
            yield info("shodan: no shodan_api_key in the keyring (osint keys set shodan_api_key), skipped")
            return
        if any(c in key for c in "&#?/ \r\n\0") or len(key) > 128:
            raise ModuleError("shodan: the stored API key has an invalid format", code="needs_key")
        ip = entity.value
        public_url = f"{API}{ip}"
        try:
            resp = await ctx.http.get(public_url, params={"key": key}, max_bytes=5_000_000, timeout=45.0)
        except ModuleError as e:  # message carries only the host, but never risk echoing the key
            raise ModuleError(str(e).replace(key, "***"), code=e.code) from None
        if resp.status == 404:
            yield info("shodan: no information available for this IP", "no_result")
            return
        check_status(resp, "shodan")
        if resp.truncated:
            raise ModuleError("shodan: response exceeded the size limit")
        body = resp.content
        if key.encode() in body:  # defensive: a proxy/error page echoing the query string
            body = body.replace(key.encode(), b"***")
        ev_obj = await ctx.save_evidence(
            body, url=public_url, content_type="application/json", note=f"{n}: host record"
        )
        yield ev_obj
        ev = ev_obj.sha256
        rec = as_dict(loads(body, "shodan"))
        if not rec:
            raise ModuleError("shodan: unexpected response shape")
        cap = opt_int(ctx, n, "max_services", 100, 1, MAX_SERVICES)
        services = _services(as_list(rec.get("data"), 1000), cap)
        ports = sorted({p for p in as_list(rec.get("ports"), 1000) if isinstance(p, int) and 0 < p < 65536})
        vulns = rec.get("vulns")
        listed = first(list(vulns), 300) if isinstance(vulns, (list, dict)) else []
        vuln_ids = sorted(x for x in (s(v, 30) for v in listed) if x)
        attrs = {
            "ports": ports or None,
            "org": s(rec.get("org"), 200),
            "isp": s(rec.get("isp"), 200),
            "os": s(rec.get("os"), 100),
            "country": s(rec.get("country_code"), 4),
            "city": s(rec.get("city"), 100),
            "last_update": s(rec.get("last_update"), 40),
            "tags": [x for x in (s(t, 50) for t in as_list(rec.get("tags"), 30)) if x] or None,
            "vulns_reported": vuln_ids or None,
            "services": services or None,
        }
        main = mk("ip", ip, n, evidence=ev, shodan={k: v for k, v in attrs.items() if v is not None})
        if main is None:
            return
        yield main
        asn = mk("asn", s(rec.get("asn"), 20), n, evidence=ev, org=s(rec.get("isp"), 200))
        if asn:
            yield asn
            yield rel(main, asn, "belongs_to", n, via="shodan")
        names = {*(as_list(rec.get("hostnames"), 100)), *(as_list(rec.get("domains"), 100))}
        for raw in sorted(x for x in names if isinstance(x, str)):
            d = mk("domain", raw, n, evidence=ev)
            if d:
                yield d
                yield rel(d, main, "resolves_to", n, via="shodan", observed=True)
        techs: set[tuple[str, str | None]] = set()
        for svc in services:
            if svc.get("product"):
                techs.add((svc["product"], svc.get("version")))
        for prod, ver in first(sorted(techs, key=lambda t: (t[0], t[1] or "")), 100):
            t = mk("technology", prod, n, evidence=ev)
            if t:
                yield t
                yield rel(main, t, "uses_technology", n, via="shodan", version=ver)
