"""Key findings about web sites: what two of them have in common, and how old a domain is. Facts of the case,
each with more than one innocent explanation, which its text names (``findings.KINDS``)."""
from __future__ import annotations

import datetime as dt
import re
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Set
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .hosts import live_address, provider_name, shared_address, shared_network, site_of, unrelated
from .kr_numbers import BUSINESS
from .store import CHECKED_HERE, IMPORTED, OTHERS

YOUNG = 90              # days
FEW = 10                # more sites than this on one certificate or address: a host or CDN, not one operator
_ASKED_BY_NAME = frozenset({"urlscan", "otx-pdns", "dnsrecon"})      # ``via``; infra.dns gives ``rdtype``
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


def _sent(seen: Iterable[Set[str]], since: float) -> dict[str, Any]:
    """Of an imported case, unless one thing was seen here at two of the sites at least. ``seen``: for each
    certificate, address ... the sites that a relation from this computer ties to it."""
    return {"checked_here": False} if since and all(len(x) < 2 for x in seen) else {}


def _forward(said: Mapping[str, Any]) -> bool:
    """Did somebody ask for the name and get this address? What the address says of itself (PTR) and the names
    that scanners put next to it, often taken from there, can be made up by whoever has the address."""
    return bool("rdtype" in said or said.get("forward_confirmed") is True
                or not said.get("via") or said["via"] in _ASKED_BY_NAME)


def _reports(r: Mapping[str, Any], since: float) -> tuple[list[Any], list[Any]]:
    """(what was reported here, what an archive says) of a relation with several sources."""
    kept = r["attrs"].get(OTHERS)
    others = {k: v for k, v in kept.items() if isinstance(v, dict)} if isinstance(kept, dict) else {}
    if since and r["ts"] <= since:
        return [], [r["attrs"], *others.values()]
    return ([r["attrs"], *(v for k, v in others.items() if not k.startswith(IMPORTED))],
            [v for k, v in others.items() if k.startswith(IMPORTED)])


def site_facts(entities: Rows, relations: Iterable[Mapping[str, Any]],
               looked: Mapping[str, list[float]], since: float = 0.0) -> Iterator[Fact]:
    """``looked``: domain -> when its registration was asked for; ``since``: when the case was imported,
    0.0 for one that was made here."""
    of: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for r in relations:
        if r["src"] in entities and r["dst"] in entities and (
                r["kind"] in ("issued_for", "resolves_to", "belongs_to", "name_server", "mail_handled_by")
                or r["kind"] == "derived_from" and r["src"].startswith(("hash:", "image:"))
                or r["kind"] == "links_to" and (r["attrs"].get("role") == "looks_alike"
                                                or r["attrs"].get("certainty") in ("one_way", "both_ways"))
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
    yield from _pictures(entities, of["derived_from"], of["links_to"], since)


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
        sites = unrelated(h for h in hosts if not provider_name(h))
        if sites and len(sites) <= FEW and not (isinstance(count, int) and count > FEW):
            groups[tuple(sites)].append(eid)
    for sites, certs in groups.items():
        newest = max(certs, key=lambda x: (str(entities[x]["attrs"].get("not_before"))[:19], x))
        e = entities[newest]
        m = _DAY.match(str(e["attrs"].get("not_before")))
        yield Fact("shared_certificate", "check", newest, (e["sources"] or [""])[0], {
            "domains": list(sites), "certificate": e["value"], **({"since": m[0]} if m else {}),
            **_sent((set(sites) if entities[x]["first_seen"] > since else
                     {site_of(entities[r["dst"]]["value"]) for r in of[x] if r["ts"] > since}
                     for x in certs), since)}, "\0".join(sites), _evidence(e))


def _addresses(entities: Rows, of: Mapping[str, list[Mapping[str, Any]]], since: float) -> Iterator[Fact]:
    servers = {r["dst"] for kind in ("name_server", "mail_handled_by") for r in of[kind]}
    cdn = {r["src"] for r in of["belongs_to"] if shared_network(entities[r["dst"]]["attrs"].get("name"))}
    there: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for r in of["resolves_to"]:
        there[r["dst"]].append(r)
    here: dict[str, set[str]] = defaultdict(set)        # address -> sites that were seen there from here
    groups: dict[tuple[str, ...], list[str]] = defaultdict(list)
    for ip, some in there.items():
        if ip in cdn or shared_address(entities[ip]["value"]):
            continue
        # every name that somebody puts there, for they show a server of many; those with a forward answer
        hosts: set[str] = set()
        asked: set[str] = set()
        for r in some:
            if r["src"] in servers:
                continue
            host, (ours, theirs) = entities[r["src"]]["value"], _reports(r, since)
            hosts.add(host)
            if any(map(_forward, ours)):
                here[ip].add(site_of(host))
                asked.add(host)
            elif any(map(_forward, theirs)):
                asked.add(host)
        # the host's own name for the machine (vps77.host.example) is no customer
        sites = unrelated(h for h in asked if h.removeprefix("www.") == (s := site_of(h))
                          or f"domain:{s}" in entities)
        if sites and len({site_of(h) for h in hosts}) <= FEW:
            groups[tuple(sites)].append(ip)
    for sites, ips in groups.items():
        e = entities[ips[0]]
        yield Fact("shared_ip", "info", ips[0], (e["sources"] or [""])[0], {
            "domains": list(sites), "ips": [entities[x]["value"] for x in ips[:5]],
            **_sent((here[x] & set(sites) for x in ips), since)}, "\0".join(sites), _evidence(e))


def _icons(entities: Rows, derived: list[Mapping[str, Any]], since: float) -> Iterator[Fact]:
    of: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for r in derived:
        if entities[r["src"]]["attrs"].get("kind") == "favicon":
            of[r["src"]].append(r)
    for eid, some in of.items():
        sites = unrelated(h for r in some if (h := _host(entities[r["dst"]]["value"])))
        if sites and len(sites) <= FEW:             # on more of them it is the icon of a program
            yield Fact("same_favicon", "info", eid, some[0]["source"],
                       {"domains": sites, **_sent([_seen_here(entities, some, "dst", since)], since)},
                       "\0".join(sites), _evidence(entities[eid]))


def _numbers(entities: Rows, named: list[Mapping[str, Any]], since: float) -> Iterator[Fact]:
    of: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for r in named:
        of[r["dst"]].append(r)
    for eid, some in of.items():
        sites = sorted({site_of(h) for r in some if (h := _host(entities[r["src"]]["value"]))})
        if len(sites) > 1:
            yield Fact("same_business_number", "check", eid, some[0]["source"], {
                "number": entities[eid]["value"], "domains": sites[:FEW], "count": len(sites),
                **_sent([_seen_here(entities, some, "src", since)], since)},
                "\0".join((eid, *sites)), pages=[r["src"] for r in some])


def _pictures(entities: Rows, derived: list[Mapping[str, Any]], links: list[Mapping[str, Any]],
              since: float) -> Iterator[Fact]:
    """One picture, or copies of it, taken from pages of several sites. The site is that of the page: the
    picture itself is often at a CDN or a seller of stock photos."""
    groups = _spread(entities, derived, links)
    ours = groups if not since else _spread(
        entities, [r for r in derived if r["ts"] > since],
        [r for r in links if r["ts"] > since and r["attrs"].get(CHECKED_HERE) is not False])
    for g in groups:
        if len(g.sites) > FEW:                      # a badge or a stock photo that everybody has
            continue
        first = min(g.pages, key=lambda i: (entities[i]["first_seen"], i))
        yield Fact("same_picture", "info", first, "web.page", {
            "file": entities[first]["value"], "domains": g.sites,
            **({} if g.distance is None else {"distance": g.distance}),
            **({} if any(x.pages.keys() <= g.pages.keys() for x in ours) else {"checked_here": False})},
            "\0".join((first, *g.sites)), pages=[*g.pages, *sorted(set().union(*g.pages.values()))])


@dataclass(slots=True)
class _Group:
    pages: dict[str, set[str]]                  # picture -> the pages that show it
    sites: list[str]
    distance: int | None                        # of the closest two from different sites; None: one file


def _spread(entities: Rows, derived: Iterable[Mapping[str, Any]],
            links: Iterable[Mapping[str, Any]]) -> list[_Group]:
    showing: dict[str, set[str]] = defaultdict(set)         # address -> pages
    alike: list[tuple[int, str, str]] = []
    for r in links:
        if r["attrs"].get("role") != "looks_alike":
            showing[r["dst"]].add(r["src"])
        elif type(far := r["attrs"].get("distance")) is int and 0 <= far <= 64:
            alike.append((far, r["src"], r["dst"]))
    pages: dict[str, set[str]] = defaultdict(set)
    for r in derived:
        if r["src"].startswith("image:"):
            pages[r["src"]] |= {p for p in showing.get(r["dst"], ()) if _host(entities[p]["value"])}
    pages = {i: p for i, p in pages.items() if p}
    alike = [x for x in alike if x[1] in pages and x[2] in pages]
    of = {i: _sites(entities, p) for i, p in pages.items()}
    group = {i: [i] for i in pages}
    for _far, a, b in alike:
        if group[a] is not group[b]:
            group[a] += (moved := group[b])
            for i in moved:
                group[i] = group[a]
    out = []
    for some in {id(g): g for g in group.values()}.values():
        if sites := unrelated(set().union(*(of[i] for i in some))):
            one = any(len(unrelated(of[i])) == len(sites) for i in some)
            near = [far for far, a, b in alike if group[a] is some and of[a] != of[b]]
            out.append(_Group({i: pages[i] for i in some}, sites, None if one else min(near)))
    return out


def _sites(entities: Rows, pages: Iterable[str]) -> frozenset[str]:
    return frozenset(site_of(_host(entities[p]["value"])) for p in pages)


def _seen_here(entities: Rows, relations: Iterable[Mapping[str, Any]], end: str, since: float) -> set[str]:
    return {site_of(h) for r in relations if r["ts"] > since and (h := _host(entities[r[end]]["value"]))}


def _host(url: str) -> str:
    """The host of a page, also of a copy of it at web.archive.org."""
    try:
        return urlsplit(live_address(url)).hostname or ""
    except ValueError:
        return ""
