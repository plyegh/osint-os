"""infra.tor_relay — is this address a Tor relay or exit? (Onionoo of the Tor Project, passive).

``GET https://onionoo.torproject.org/details?search=<ip>`` (https://metrics.torproject.org/onionoo.html,
CC0): ``{"relays_published", "relays": [{"nickname", "fingerprint", "or_addresses": ["ip:port"],
"exit_addresses": ["ip"], "flags", ...}], "bridges": []}`` with the relays of the past week.
The search matches the *beginning* of an address (192.0.2.1 also finds 192.0.2.10), so every relay is
compared with the whole address, and no ``limit`` is sent because it could cut off the right one.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import AsyncIterator
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import as_dict, as_list, fetch_json, first, info, mk, not_sent, public_net, s

API = "https://onionoo.torproject.org/details"
FIELDS = ("nickname,fingerprint,or_addresses,exit_addresses,flags,running,first_seen,last_seen,"
          "contact,as,as_name,version")
MAX_RELAYS = 20
_FP = re.compile(r"[0-9A-F]{40}")


def _addr(v: Any, *, port: bool = False) -> Any:
    """Parsed address of ``ip``, ``ip:port`` or ``[ip]:port``; None when it is none."""
    if not isinstance(v, str):
        return None
    v = v.rpartition(":")[0] if port else v
    try:
        return ipaddress.ip_address(v.strip("[]"))
    except ValueError:
        return None


class TorRelay(Module):
    name = "infra.tor_relay"
    title = "Tor relay check (Onionoo)"
    title_ko = "Tor 릴레이 확인(Onionoo)"
    description = (
        "Whether an IP was a Tor relay or exit in the past week, with nickname, fingerprint, flags and "
        "dates. Traffic from an exit comes from Tor users, not from the operator. Bridges are not listed."
    )
    description_ko = (
        "지난 1주일 동안 IP가 Tor 릴레이나 출구였는지 확인하고 별명, 지문, 플래그, 날짜를 가져옵니다. "
        "출구에서 나온 트래픽은 운영자가 아니라 Tor 사용자의 것입니다. 브리지는 나오지 않습니다."
    )
    category = "infra"
    input_types = frozenset({"ip"})
    output_types = frozenset({"ip"})
    level = "passive"
    hosts = ("onionoo.torproject.org",)
    rate_per_host = 1.0
    timeout = 60.0
    catalog_refs = ()
    volatile_attrs = ("tor.as_of", "tor.relays.last_seen")
    probe = ("ip", "131.188.40.189")  # gabelmoo, a directory authority: its address is built into Tor

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        net = public_net(entity.value)
        if net is None:
            yield not_sent("tor relay")
            return
        ip = net[0]
        term = f"[{ip}]" if ip.version == 6 else str(ip)
        f = await fetch_json(ctx, API, what="onionoo", params={"search": term, "fields": FIELDS},
                             max_bytes=5_000_000, not_found_ok=False)
        doc = as_dict(f.data if f else None)
        if f is None or not isinstance(doc.get("relays"), list):
            raise ModuleError("onionoo: unexpected response shape")
        yield f.evidence
        published = s(doc.get("relays_published"), 30)
        relays = []
        is_exit = False
        for raw in as_list(doc["relays"], 5000):
            r = as_dict(raw)
            accepts = any(_addr(a, port=True) == ip for a in as_list(r.get("or_addresses"), 50))
            exits = any(_addr(a) == ip for a in as_list(r.get("exit_addresses"), 200))
            fp = r.get("fingerprint")
            if not (accepts or exits) or not isinstance(fp, str) or not _FP.fullmatch(fp):
                continue
            flags = [x for x in (s(v, 30) for v in as_list(r.get("flags"), 30)) if x]
            is_exit = is_exit or exits or "Exit" in flags
            row = {
                "nickname": s(r.get("nickname"), 19), "fingerprint": fp, "flags": flags,
                "running": r.get("running") if isinstance(r.get("running"), bool) else None,
                "accepts_connections_here": accepts, "exited_from_here_past_day": exits,
                "first_seen": s(r.get("first_seen"), 30), "last_seen": s(r.get("last_seen"), 30),
                "as": s(r.get("as"), 20), "as_name": s(r.get("as_name"), 200),
                "version": s(r.get("version"), 40), "contact": s(r.get("contact"), 300),
                "link": f"https://metrics.torproject.org/rs.html#details/{fp}",
            }
            relays.append({k: v for k, v in row.items() if v is not None and v != []})
        if not relays:
            yield info(f"tor relay: no relay used this address in the past week "
                       f"(list of {published or 'today'}); bridges are not public", "no_result")
            return
        main = mk("ip", entity.value, n, evidence=f.evidence.sha256,
                  tor={"relay": True, "exit": is_exit, "count": len(relays), "as_of": published,
                       "relays": first(relays, MAX_RELAYS)})
        if main:
            yield main
