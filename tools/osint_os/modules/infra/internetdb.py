"""infra.internetdb — Shodan InternetDB: ports, CPEs and tags of an IP without a key (passive).

``GET https://internetdb.shodan.io/<ip>`` (https://blog.shodan.io/introducing-the-internetdb-api/):
``{"ip", "hostnames", "ports", "cpes", "tags", "vulns"}``, refreshed about weekly; 404 = nothing known.
Terms: free for non-commercial use. ``vulns`` are guesses from version banners (a patched package keeps
its version string), so they are stored as ``cves_guessed_from_version``.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import AsyncIterator
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import as_dict, as_list, fetch_json, info, mk, not_sent, public_net, rel, s

API = "https://internetdb.shodan.io/"
NOTE = "CVE numbers are guessed from version banners, not tested; data can be a week old"
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")


class InternetDb(Module):
    name = "infra.internetdb"
    title = "Open ports without a key (Shodan InternetDB)"
    title_ko = "열린 포트 조회(Shodan InternetDB, 키 불필요)"
    description = (
        "Open ports, software (CPE), tags and host names of an IP from Shodan InternetDB; no key, weekly "
        "data. CVEs are version guesses. The service is free for non-commercial use only."
    )
    description_ko = (
        "Shodan InternetDB에서 IP의 열린 포트, 소프트웨어(CPE), 태그, 호스트 이름을 가져옵니다. 키가 "
        "필요 없고 매주 갱신됩니다. CVE는 버전으로 추정한 값입니다. 비상업적 용도로만 무료입니다."
    )
    category = "infra"
    input_types = frozenset({"ip"})
    output_types = frozenset({"ip", "domain"})
    level = "passive"
    hosts = ("internetdb.shodan.io",)
    rate_per_host = 1.0
    timeout = 60.0
    catalog_refs = ()
    probe = ("ip", "1.1.1.1")  # Cloudflare's public resolver: open ports and a host name, always

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        if public_net(entity.value) is None:
            yield not_sent("internetdb")
            return
        f = await fetch_json(ctx, API + entity.value, what="internetdb", max_bytes=1_000_000)
        if f is None:
            yield info("internetdb: nothing known about this address", "no_result")
            return
        yield f.evidence
        ev = f.evidence.sha256
        rec = as_dict(f.data)
        if rec.get("ip") != entity.value and not _same_ip(rec.get("ip"), entity.value):
            raise ModuleError("internetdb: the answer is not about this address")
        ports = sorted({p for p in as_list(rec.get("ports"), 1000)
                        if isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536})
        cves = sorted({v for v in as_list(rec.get("vulns"), 500) if isinstance(v, str) and _CVE.fullmatch(v)})
        data: dict[str, Any] = {
            "ports": ports,
            "cpes": [x for x in (s(c, 200) for c in as_list(rec.get("cpes"), 100)) if x],
            "tags": [x for x in (s(t, 50) for t in as_list(rec.get("tags"), 30)) if x],
            "cves_guessed_from_version": cves,
            "note": NOTE if cves else None,
        }
        main = mk("ip", entity.value, n, evidence=ev, internetdb={k: v for k, v in data.items() if v})
        if main is None:
            return
        yield main
        for raw in as_list(rec.get("hostnames"), 100):
            d = mk("domain", raw, n, evidence=ev) if isinstance(raw, str) else None
            if d:
                yield d
                yield rel(d, main, "resolves_to", n, via="internetdb", observed=True)


def _same_ip(a: Any, b: str) -> bool:
    try:
        return isinstance(a, str) and ipaddress.ip_address(a) == ipaddress.ip_address(b)
    except ValueError:
        return False
