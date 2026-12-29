"""Key findings about web sites: what two of them have in common, and how old a domain is. Facts of the case,
each with more than one innocent explanation, which its text names (``findings.KINDS``)."""
from __future__ import annotations

import datetime as dt
import re
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .hosts import shared_address, shared_network, site_of, snapshot_of, unrelated
from .kr_numbers import BUSINESS

YOUNG = 90              # days
FEW = 10                # more sites than this on one certificate or address: a host or CDN, not one operator
_DAY = re.compile(r"(\d{4})-(\d\d)-(\d\d)")

Rows = Mapping[str, Mapping[str, Any]]


@dataclass(slots=True)
class Fact:
    kind: str
    severity: str
    entity_id: str
    module: str
    params: dict[str, Any]
    key: str                                    # with the kind it makes the id of the finding
    evidence: list[str] = field(default_factory=list)       # sha256
    pages: list[str] = field(default_factory=list)          # entities whose evidence belongs to it, too


def _evidence(e: Mapping[str, Any]) -> list[str]:
    sha = e["attrs"].get("evidence")
    return [sha] if isinstance(sha, str) else []


def _sent(relations: Iterable[Mapping[str, Any]], since: float) -> dict[str, Any]:
    """Of an imported case, when nothing of it was seen here after ``since``."""
    return {"checked_here": False} if since and all(r["ts"] <= since for r in relations) else {}


def site_facts(entities: Rows, relations: Iterable[Mapping[str, Any]],
               looked: Mapping[str, list[float]], since: float = 0.0) -> Iterator[Fact]:
    """``looked``: domain -> when its registration was asked for; ``since``: when the case was imported,
    0.0 for one that was made here."""
    of: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for r in relations:
        if r["src"] in entities and r["dst"] in entities and (
                r["kind"] in ("issued_for", "resolves_to", "belongs_to", "name_server", "mail_handled_by")
                or r["kind"] == "derived_from" and r["src"].startswith("hash:")
                or r["kind"] == "mentions" and r["attrs"].get("role") == BUSINESS):
            of[r["kind"]].append(r)
    for eid, e in entities.items():
        at = looked.get(eid) or [e["first_seen"]]
        if e["type"] == "domain" and (young := _young(e, at)):
            theirs = {"checked_here": False} if since and max(at) <= since else {}
            yield Fact("young_domain", "check", eid, "infra.rdap", {"domain": e["value"], **young, **theirs},
                       young["registered"])
    yield from _certificates(entities, of["issued_for"], since)
    yield from _addresses(entities, of, since)
    yield from _icons(entities, of["derived_from"], since)
    yield from _numbers(entities, of["mentions"], since)


def _young(e: Mapping[str, Any], looked: Iterable[float]) -> dict[str, Any] | None:
    rdap = e["attrs"].get("rdap")
    events = rdap.get("events") if isinstance(rdap, dict) else None
    m = _DAY.match(str(events.get("registration"))) if isinstance(events, dict) else None
    if m is None:
        return None
    try:
        born = dt.date(int(m[1]), int(m[2]), int(m[3]))
    except ValueError:
        return None
    # the first look after it was registered: a later one does not make it older
    ages = [n for t in looked if (n := (dt.datetime.fromtimestamp(t, dt.UTC).date() - born).days) >= 0]
    if not ages or min(ages) >= YOUNG:
        return None
    return {"registered": born.isoformat(), "days": min(ages)}


def _certificates(entities: Rows, issued: list[Mapping[str, Any]], since: float) -> Iterator[Fact]:
    of: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for r in issued:
        of[r["src"]].append(r)
    groups: dict[tuple[str, ...], list[str]] = defaultdict(list)    # renewed every few weeks: one finding
    for eid, some in of.items():
        a = entities[eid]["attrs"]
        names, count = a.get("names"), a.get("site_count")
        hosts = [entities[r["dst"]]["value"] for r in some] + [
            x for x in (names if isinstance(names, list) else ()) if isinstance(x, str) and "." in x]
        sites = unrelated(h for h in hosts if not shared_network(h))
        if sites and len(sites) <= FEW and not (isinstance(count, int) and count > FEW):
            groups[tuple(sites)].append(eid)
    for sites, certs in groups.items():
        newest = max(certs, key=lambda x: (str(entities[x]["attrs"].get("not_before"))[:19], x))
        e = entities[newest]
        m = _DAY.match(str(e["attrs"].get("not_before")))
        yield Fact("shared_certificate", "check", newest, (e["sources"] or [""])[0], {
            "domains": list(sites), "certificate": e["value"], **({"since": m[0]} if m else {}),
            **_sent((r for x in certs for r in of[x]), since)}, "\0".join(sites), _evidence(e))


def _addresses(entities: Rows, of: Mapping[str, list[Mapping[str, Any]]], since: float) -> Iterator[Fact]:
    servers = {r["dst"] for kind in ("name_server", "mail_handled_by") for r in of[kind]}
    cdn = {r["src"] for r in of["belongs_to"] if shared_network(entities[r["dst"]]["attrs"].get("name"))}
    there: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for r in of["resolves_to"]:
        there[r["dst"]].append(r)
    groups: dict[tuple[str, ...], list[str]] = defaultdict(list)
    for ip, some in there.items():
        if ip in cdn or shared_address(entities[ip]["value"]):
            continue
        hosts = {entities[r["src"]]["value"] for r in some if r["src"] not in servers}
        # the host's own name for the machine (vps77.host.example) is no customer
        sites = unrelated(h for h in hosts if h.removeprefix("www.") == (s := site_of(h))
                          or f"domain:{s}" in entities)
        if sites and len({site_of(h) for h in hosts}) <= FEW:
            groups[tuple(sites)].append(ip)
    for sites, ips in groups.items():
        e = entities[ips[0]]
        yield Fact("shared_ip", "info", ips[0], (e["sources"] or [""])[0], {
            "domains": list(sites), "ips": [entities[x]["value"] for x in ips[:5]],
            **_sent((r for x in ips for r in there[x]), since)}, "\0".join(sites), _evidence(e))


def _icons(entities: Rows, derived: list[Mapping[str, Any]], since: float) -> Iterator[Fact]:
    of: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for r in derived:
        if entities[r["src"]]["attrs"].get("kind") == "favicon":
            of[r["src"]].append(r)
    for eid, some in of.items():
        sites = unrelated(h for r in some if (h := _host(entities[r["dst"]]["value"])))
        if sites and len(sites) <= FEW:             # on more of them it is the icon of a program
            yield Fact("same_favicon", "info", eid, some[0]["source"],
                       {"domains": sites, **_sent(some, since)}, "\0".join(sites), _evidence(entities[eid]))


def _numbers(entities: Rows, named: list[Mapping[str, Any]], since: float) -> Iterator[Fact]:
    of: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for r in named:
        of[r["dst"]].append(r)
    for eid, some in of.items():
        sites = sorted({site_of(h) for r in some if (h := _host(entities[r["src"]]["value"]))})
        if len(sites) > 1:
            yield Fact("same_business_number", "check", eid, some[0]["source"], {
                "number": entities[eid]["value"], "domains": sites[:FEW], "count": len(sites),
                **_sent(some, since)},
                "\0".join((eid, *sites)), pages=[r["src"] for r in some])


def _host(url: str) -> str:
    """The host of a page, also of a copy of it at web.archive.org."""
    try:
        return urlsplit((snapshot_of(url) or (url,))[0]).hostname or ""
    except ValueError:
        return ""
