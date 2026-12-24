"""infra.ripestat — announced prefix, origin AS, routing history and abuse contact (RIPEstat, passive).

``GET https://stat.ripe.net/data/<call>/data.json?resource=<r>`` (https://stat.ripe.net/docs/data_api):
``{"status": "ok"|"error"|"maintenance", "data": {...}}``. Calls: ``prefix-overview`` (``resource``,
``announced``, ``asns: [{asn, holder}]``), ``as-overview`` (``holder``, ``announced``),
``routing-history`` (``by_origin: [{origin, prefixes: [{prefix, timelines: [{starttime, endtime}]}]}]``)
and ``abuse-contact-finder`` (``abuse_contacts``, ``authoritative_rir``). At most 8 requests at once per
address; this module sends one after the other. Private and reserved resources are never sent.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import AsyncIterator
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import Fetched, as_dict, as_list, clip, fetch_json, info, mk, rel, s, warn

API = "https://stat.ripe.net/data/{}/data.json"
MAX_HISTORY = 20
MAX_ORIGINS = 5
Net = ipaddress.IPv4Network | ipaddress.IPv6Network
_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")


def public_net(value: str) -> Net | None:
    """The network of an address or block, or None when it is not public address space."""
    net = ipaddress.ip_network(value, strict=False)
    mapped = getattr(net[0], "ipv4_mapped", None)
    if mapped is not None:                  # ::ffff:8.8.8.8
        net = ipaddress.ip_network((mapped, max(net.prefixlen - 96, 0)), strict=False)
    for addr in (net[0], net[-1]):
        if (not addr.is_global or addr.is_multicast or addr.is_reserved
                or getattr(addr, "is_site_local", False)):
            return None
    return net


def public_asn(number: int) -> bool:
    """False for the numbers that IANA reserves (RFC 7607, 6793, 5398, 6996, 7300)."""
    return 0 < number < 4_200_000_000 and number != 23456 and not 64496 <= number <= 131071


def history(data: dict[str, Any]) -> list[dict[str, str]]:
    """One row per origin and prefix with the first and last time it was seen, newest first."""
    rows = []
    for o in as_list(data.get("by_origin"), 200):
        origin = mk("asn", as_dict(o).get("origin"), "")
        for p in as_list(as_dict(o).get("prefixes"), 500):
            net = mk("netblock", as_dict(p).get("prefix"), "")
            spans = [as_dict(t) for t in as_list(as_dict(p).get("timelines"), 5000)]
            first = [t for t in (_time(x.get("starttime")) for x in spans) if t]
            last = [t for t in (_time(x.get("endtime")) for x in spans) if t]
            if origin and net and first and last:
                rows.append({"origin": origin.value, "prefix": net.value,
                             "first_seen": min(first), "last_seen": max(last)})
    return sorted(rows, key=lambda r: (r["last_seen"], r["first_seen"]), reverse=True)


async def _call(ctx: Context, call: str, resource: str, **params: str) -> Fetched:
    what = f"ripestat {call}"
    f = await fetch_json(ctx, API.format(call), what=what, params={"resource": resource, **params},
                         max_bytes=5_000_000, timeout=60.0, not_found_ok=False)
    doc = as_dict(f.data if f else None)
    if f is None or doc.get("status") != "ok" or not isinstance(doc.get("data"), dict):
        raise ModuleError(f"{what}: no usable answer (status {clip(doc.get('status'), 40)})")
    f.data = doc["data"]
    return f


class RipeStat(Module):
    name = "infra.ripestat"
    title = "Routing history and abuse contact (RIPEstat)"
    title_ko = "라우팅 이력과 악용 신고 연락처(RIPEstat)"
    description = (
        "Announced prefix, origin AS and its holder, earlier origins of the prefix and the abuse contact of "
        "an IP, netblock or AS number, from RIPEstat. No key."
    )
    description_ko = (
        "RIPEstat에서 IP, 네트워크 대역, AS 번호의 광고 대역, 출발 AS와 보유자, 과거 출발 AS, 악용 신고 "
        "연락처를 가져옵니다. 키가 필요 없습니다."
    )
    category = "infra"
    input_types = frozenset({"ip", "netblock", "asn"})
    output_types = frozenset({"ip", "netblock", "asn", "email"})
    level = "passive"
    hosts = ("stat.ripe.net",)
    rate_per_host = 1.0
    timeout = 120.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        net = None
        if entity.type == "asn":
            public = public_asn(int(entity.value[2:]))
            resource = entity.value
            calls = ["as-overview", "abuse-contact-finder"]
        else:
            net = public_net(entity.value)
            public, resource = net is not None, str(net)
            calls = ["prefix-overview", "routing-history", "abuse-contact-finder"]
        if not public:
            yield info("ripestat: private or reserved, nothing asked")
            return

        out: dict[str, Any] = {}
        evidence: list[str] = []
        failed: list[str] = []
        error: ModuleError | None = None
        emails: list[Entity] = []
        for call in calls:
            try:
                # the history of the announced prefix, once the overview has named it
                if call == "routing-history":
                    f = await _call(ctx, call, out.get("prefix", resource), max_rows="500")
                else:
                    f = await _call(ctx, call, resource)
                block = _block(f.data, net) if call == "prefix-overview" and net else None
            except ModuleError as e:
                failed.append(call)
                error = error or e
                if e.code in ("offline", "rate_limited"):
                    failed += calls[calls.index(call) + 1:]
                    break
                continue
            yield f.evidence
            ev = f.evidence.sha256
            evidence.append(ev)
            d = f.data
            if call == "as-overview":
                out |= {"holder": s(d.get("holder"), 200), "announced": _bool(d.get("announced"))}
            elif call == "prefix-overview":
                out["announced"] = _bool(d.get("announced"))
                if not (out["announced"] and block):
                    continue
                out["prefix"] = str(block)
                nb = mk("netblock", block, n, evidence=ev)
                if nb is None:
                    continue
                if nb.id != entity.id:
                    yield nb
                    yield rel(entity, nb, "belongs_to", n, via="ripestat")
                for a in as_list(d.get("asns"), MAX_ORIGINS):
                    a = as_dict(a)
                    asn = mk("asn", a.get("asn"), n, evidence=ev, name=s(a.get("holder"), 200))
                    if asn:
                        yield asn
                        yield rel(nb, asn, "belongs_to", n, via="ripestat")
            elif call == "routing-history":
                rows = history(d)
                out["routing_history"] = rows[:MAX_HISTORY]
                out["origins_seen"] = sorted({r["origin"] for r in rows})[:50]
                if len(rows) > MAX_HISTORY:
                    yield info(f"ripestat: {len(rows)} routes in the history, kept the latest {MAX_HISTORY}")
            else:
                out["registry"] = s(d.get("authoritative_rir"), 40)
                emails = [e for e in (mk("email", x, n, evidence=ev, role="abuse")
                                      for x in as_list(d.get("abuse_contacts"), 5)) if e]
                out["abuse_contacts"] = [e.value for e in emails]
        if error and not evidence:
            raise error
        main = mk(entity.type, entity.value, n, evidence=evidence[0],
                  ripestat={k: v for k, v in out.items() if v not in (None, "", [])})
        if main:
            yield main
        for e in emails:
            yield e
            yield rel(entity, e, "registered_by", n, role="abuse")
        if failed:
            yield warn(f"ripestat: no answer for {', '.join(failed)} ({error}); unknown, not absent")
        elif not (out.get("announced") or out.get("routing_history") or emails):
            yield info("ripestat: not announced, and no history or abuse contact is known")


def _block(data: dict[str, Any], net: Net) -> Net:
    """The prefix the overview is about; it must be the one asked for or cover it."""
    try:
        block = ipaddress.ip_network(str(data.get("resource")), strict=False)
    except ValueError:
        block = None
    if block is None or block.version != net.version or not net.subnet_of(block):  # type: ignore[arg-type]
        raise ModuleError("ripestat: the answer is not about this address")
    return block


def _bool(v: Any) -> bool | None:
    return v if isinstance(v, bool) else None


def _time(v: Any) -> str | None:
    m = _TIME.match(v) if isinstance(v, str) else None
    return m[0] if m else None
