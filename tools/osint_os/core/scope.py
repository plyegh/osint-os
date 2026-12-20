"""Case scope: the authorised targets for level ``active`` (domains incl. sub-domains, IPs,
CIDR netblocks)."""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from .entities import Entity, InvalidEntity, normalize

ScopeEntry = tuple[str, str]   # (kind, normalised value) kind in domain|ip|netblock


def parse_scope(entries: Iterable[str]) -> list[str]:
    """Validate and normalise scope strings; raises ValueError for anything else."""
    out: list[str] = []
    for raw in entries:
        raw = str(raw).strip()
        if not raw:
            continue
        kind, val = _classify(raw)
        norm = val if kind != "netblock" else str(ipaddress.ip_network(val, strict=False))
        if norm not in out:
            out.append(norm)
    return out


def _classify(raw: str) -> ScopeEntry:
    for kind in ("ip", "netblock", "domain"):
        if kind == "netblock" and "/" not in raw:
            continue
        try:
            return kind, normalize(kind, raw)
        except InvalidEntity:
            continue
    raise ValueError(f"invalid scope entry {raw!r} (expected domain, IP or CIDR)")


def in_scope(entity: Entity, scope: Iterable[str]) -> bool:
    entries = [_classify(s) for s in scope if str(s).strip()]
    if not entries:
        return False
    if entity.type == "netblock":
        net = ipaddress.ip_network(entity.value, strict=False)
        return any(k == "netblock" and net.version == ipaddress.ip_network(v).version
                   and net.subnet_of(ipaddress.ip_network(v)) for k, v in entries)  # type: ignore[arg-type]
    from .egress import target_host  # lazy: egress imports httpx (fast CLI start)
    host = target_host(entity)
    if host is None:
        return False
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    for kind, val in entries:
        if ip is not None:
            if kind == "ip" and ip == ipaddress.ip_address(val):
                return True
            if kind == "netblock" and ip in ipaddress.ip_network(val):
                return True
        elif kind == "domain" and (host == val or host.endswith("." + val)):
            return True
    return False
