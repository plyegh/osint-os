"""A source shows one entry more than a module keeps. The module must say that its answer is not complete:
a watch would call the entry that fell out "removed" although the source still has it."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from functools import partial
from types import SimpleNamespace
from typing import Any

import pytest
from conftest import FakeContext, fixture_bytes

from osint_os.core import cuts
from osint_os.core.entities import Entity, LogEvent
from osint_os.core.module import BinResult, HttpResponse
from osint_os.modules import REGISTRY
from osint_os.modules.infra import crtsh_cert
from osint_os.modules.infra._common import MAX_TXT
from osint_os.modules.person import sanctions
from osint_os.modules.person._profiles import _SITES
from osint_os.modules.person.pgp import dearmor

DOM, IP = Entity("domain", "example.com"), Entity("ip", "8.8.8.8")
SHA = "a" * 64
FAR = {"lat": 37.0, "lon": 127.0}


def ips(n: int) -> list[str]:
    return [f"8.8.{i >> 8}.{i & 255}" for i in range(n)]


def names(n: int) -> list[str]:
    return [f"h{i}.example.com" for i in range(n)]


def http(body: Any) -> Callable[[FakeContext], None]:
    """Every request gets ``body``, or what the function makes of the URL and the parameters."""

    def setup(ctx: FakeContext) -> None:
        async def do(method: str, url: str, params: Any, max_bytes: int, payload: Any) -> HttpResponse:
            got = body(url, params or {}) if callable(body) else body
            raw = got if isinstance(got, bytes) else json.dumps(got).encode()
            return HttpResponse(status=200, url=url, headers={}, content=raw, truncated=False)

        ctx.http._do = do  # type: ignore[method-assign]

    return setup


def github(url: str, params: Any, social: int = 0, profiles: int = 0, mails: int = 0, repos: int = 0,
           **repo: str) -> Any:
    if url.endswith("/social_accounts"):
        return [{"provider": "generic", "url": f"https://{h}/"} for h in names(social)]
    if url.endswith("/repos"):
        return [{"name": f"r{i}", **{k: v.format(i) for k, v in repo.items()}} for i in range(repos)]
    if url.endswith("/readme"):
        found = [site[2].format(f"abc{i}") for site in _SITES.values() for i in range(profiles)]
        return "\n".join(found + [f"mailto:{i}@example.co.kr" for i in range(mails)]).encode()
    return {"login": "a"}


def with_key(name: str, setup: Callable[[FakeContext], None]) -> Callable[[FakeContext], None]:
    def both(ctx: FakeContext) -> None:
        ctx._secrets[name] = "k"
        setup(ctx)

    return both


def dns(**answers: list[str]) -> Callable[[FakeContext], None]:
    def setup(ctx: FakeContext) -> None:
        async def resolve(name: str, rdtype: str) -> list[str]:
            return answers.get(rdtype, [])

        ctx.dns.resolve = resolve  # type: ignore[method-assign]

    return setup


def tool(name: str, stdout: str) -> Callable[[FakeContext], None]:
    def setup(ctx: FakeContext) -> None:
        ctx.bins[name] = BinResult(returncode=0, stdout=stdout.encode(), stderr=b"", timed_out=False)

    return setup


def ripestat(url: str, params: Any) -> Any:
    data = {
        "prefix-overview": {"announced": True, "resource": "8.8.8.0/24", "block": {"resource": "8.8.8.0/24"},
                            "asns": [{"asn": i, "holder": "h"} for i in range(1, 7)]},
        "routing-history": {"by_origin": []},
        "abuse-contact-finder": {"abuse_contacts": [f"a{i}@example.com" for i in range(6)]},
    }
    return {"status": "ok", "data": next(v for k, v in data.items() if k in url)}


def wikidata(url: str, params: Any) -> Any:
    if params["action"] == "wbsearchentities":
        return {"search": [{"id": f"Q{i}", "label": "Kim"} for i in range(1, 9)]}
    return {"entities": {}}


def shodan(**kw: Any) -> Callable[[FakeContext], None]:
    def setup(ctx: FakeContext) -> None:
        ctx._secrets["shodan_api_key"] = "k" * 32
        http({"ip_str": IP.value, **kw})(ctx)

    return setup


def pgp_key(uids: int) -> bytes:
    raw = dearmor(fixture_bytes("pgp_alice.asc").decode())
    for i in range(uids):
        uid = f"<a{i}@example.com>".encode()
        raw += bytes([0xB4, len(uid)]) + uid
    body = base64.b64encode(raw).decode()
    return f"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{body}\n-----END PGP PUBLIC KEY BLOCK-----\n".encode()


def cert_names(ctx: FakeContext) -> None:
    http(b"cert")(ctx)


def rdap(**kw: Any) -> tuple[Entity, Callable[[FakeContext], None]]:
    return DOM, http({"objectClassName": "domain", "ldhName": DOM.value, **kw})


def contact(**kw: Any) -> dict[str, Any]:
    return {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "R"]]], **kw}


def gitxray(**kw: Any) -> tuple[Entity, Callable[[FakeContext], None]]:
    repo = {"results": {"info": ["x"]}, "contributors": [], "anonymous_contributors": [], **kw}
    return Entity("url", "https://github.com/a/b"), tool("gitxray", json.dumps({"repositories": [repo]}))


WIKI = Entity("person", "Kim")
SHIP, PLANE, SPOT = Entity("vessel", "imo:9074729"), Entity("aircraft", "a1b2c3"), Entity("geo", "37,127")
TOR = {"nickname": "n", "or_addresses": [IP.value + ":9001"], "flags": []}
CT = {"dns_names": ["example.com"], "cert_sha256": SHA}

# module -> (entity, what the source answers), one entry too many each time
OVER: dict[str, list[tuple[Entity, Callable[[FakeContext], None]]]] = {
    "infra.asn": [(IP, dns(TXT=[f'"15169 | 8.8.{i}.0/24 | US | arin | 2000-01-01"' for i in range(11)])),
                  (IP, dns(TXT=['"1 2 3 4 5 6 | 8.8.8.0/24 | US | arin | 2000-01-01"']))],
    "infra.certspotter": [(DOM, http([{**CT, "id": "1", "dns_names": names(1001)}])),
                          (DOM, http([{**CT, "id": "1", "dns_names": names(101)}])),
                          (DOM, http([{**CT, "id": "1"}, {**CT, "id": "2"}]))],   # always a next page
    "infra.crtsh": [(DOM, http([{"id": 1, "name_value": "\n".join(names(5001))}])),
                    (DOM, http([{"id": 1, "name_value": "\n".join(names(101))}])),
                    (DOM, http([{"id": i, "name_value": "example.com"} for i in range(501)]))],
    "infra.crtsh_cert": [(Entity("certificate", f"sha256:{SHA}"), cert_names)],
    "infra.dns": [(DOM, dns(A=ips(51))), (DOM, dns(MX=[f"{i} mx{i}.example.com." for i in range(51)])),
                  (DOM, dns(TXT=[f'"v{i}"' for i in range(MAX_TXT + 1)]))],
    "infra.gdelt_news": [(Entity("keyword", "acme"), http({"articles": [
        {"url": f"https://e.org/{i}", "title": str(i)} for i in range(26)]}))],
    "infra.gleif": [(Entity("organization", "Acme"), http({"data": [{"id": "x"}] * 11})),
                    (Entity("organization", "Acme"), http({"data": [{"attributes": {
                        "lei": "5493001KJTIIGC8Y1R12", "bic": [f"B{i}" for i in range(11)],
                        "entity": {"legalName": {"name": "Acme"}}}}]}))],
    "infra.internetdb": [(IP, http({"ip": IP.value, k: v})) for k, v in {
        "ports": [*range(1, 1002)], "hostnames": names(101), "tags": names(31), "cpes": names(101),
        "vulns": [f"CVE-2020-{i:04d}" for i in range(501)]}.items()],
    "infra.otx_pdns": [(DOM, with_key("otx_api_key", http({"passive_dns": [
        {"record_type": "A", "hostname": h, "address": IP.value} for h in names(1001)]})))],
    "infra.ptr": [(IP, dns(PTR=names(21), A=[IP.value])), (IP, dns(PTR=names(1), A=ips(51)))],
    "infra.rdap": [rdap(nameservers=[{"ldhName": h} for h in names(21)]), rdap(status=names(21)),
                   rdap(events=[{"eventAction": h, "eventDate": "2020-01-01T00:00:00Z"} for h in names(51)]),
                   rdap(entities=[contact(handle=str(i)) for i in range(51)]),
                   rdap(entities=[contact(roles=names(11))]),
                   rdap(entities=[contact(vcardArray=["vcard", [["email", {}, "text", f"a{i}@example.com"]
                                                               for i in range(6)]])])],
    "infra.ripestat": [(Entity("netblock", "8.8.8.0/24"), http(ripestat))],
    "infra.shodan_host": [(IP, shodan(**{k: v})) for k, v in {
        "ports": [*range(1, 1002)], "tags": names(31), "hostnames": names(101), "domains": names(101),
        "vulns": names(301), "data": [{"port": i, "transport": "tcp"} for i in range(1, 102)]}.items()],
    "infra.theharvester": [
        (DOM, tool("theHarvester", "[*] Hosts found: 1\nh.example.com:" + ", ".join(ips(21)))),
        (DOM, tool("theHarvester", "[*] Hosts found: 1\n" + "h.example.com\n" * 50_000))],
    "infra.tor_relay": [(IP, http({"relays": [{**TOR, "fingerprint": f"{i:040X}"} for i in range(21)]})),
                        (IP, http({"relays": [{**TOR, "fingerprint": "A" * 40, "flags": names(31)}]}))],
    "infra.urlscan": [(DOM, http({"results": [{"page": {"domain": h, "url": f"https://{h}/"}}
                                              for h in names(101)]}))],
    "infra.wayback": [(DOM, http([["original", "timestamp", "mimetype", "statuscode"]] + [
        [f"https://{h}/", "20200101000000", "text/html", "200"] for h in names(501)]))],
    "infra.waymore": [(DOM, tool("waymore", "\n".join(f"https://{h}/" for h in names(5001))))],
    "media.aircraft": [(PLANE, http({"now": 1, "ac": [{"hex": "a1b2c3", **FAR, "seen_pos": 1}] * 101}))],
    "media.overpass": [(SPOT, http({"elements": [{"type": "node", "id": i, **FAR, "tags": {"name": str(i)}}
                                                 for i in range(51)]}))],
    "media.satellite_scenes": [(SPOT, http({"features": [
        {"id": f"S2A_{i}", "properties": {"datetime": "2026-01-01T00:00:00Z", "eo:cloud_cover": i}}
        for i in range(6)]}))],
    "media.vessel": [(SHIP, http(lambda url, params: {"features": []} if "locations" in url else [
        {"mmsi": 230000000 + i, "imo": 9074729, "name": "X"} for i in range(4)]))],
    "person.bluesky": [(Entity("username", "a.bsky.social"), http({
        "did": "did:plc:" + "a" * 24, "handle": "a.bsky.social", **kw})) for kw in (
            {"labels": [{"val": h} for h in names(21)]},
            {"links": [{"url": f"https://{h}/"} for h in names(11)]})],
    "person.email_domain": [(Entity("email", "a@example.com"),
                             dns(MX=[f"{i} mx{i}.example.com." for i in range(21)])),
                            (Entity("email", "a@example.com"),
                             dns(TXT=[f'"v{i}"' for i in range(MAX_TXT + 1)]))],
    "person.github": [(Entity("username", "a"), http(partial(github, **kw))) for kw in (
        {"social": 21}, {"profiles": 3}, {"mails": 11}, {"repos": 16}, {"repos": 6, "language": "L{}"},
        {"repos": 101}, {"repos": 16, "homepage": "https://h{}.example.com/"})],
    "person.github_site": [(Entity("username", "a"), http(body)) for body in (
        "".join(f'<html><a rel=me href="https://{h}/">' for h in names(61)).encode(),
        "".join(f'<html><a href="mailto:{i}@example.co.kr">' for i in range(21)).encode())],
    "person.keybase": [(Entity("username", "ab"), http({"them": [{
        "basics": {"username": "ab"}, "proofs_summary": {"by_presentation_group": groups}}]})) for groups in (
            {"github": [{"nametag": f"u{i}"} for i in range(51)]},
            {f"s{i}": [{"nametag": "u", "service_url": f"https://s{i}.org/"}] for i in range(101)})],
    "person.gitxray": [gitxray(contributors=[{"name": f"u{i}", "results": {}} for i in range(501)]),
                       gitxray(results={"info": names(41)}), gitxray(anonymous_contributors=[{}] * 501),
                       gitxray(results={f"k{i}": ["x"] for i in range(101)})],
    "person.gravatar": [(Entity("email", "a@example.com"), http({"entry": [
        {"preferredUsername": "a", k: v}]})) for k, v in {
            "accounts": [{"url": f"https://{h}/"} for h in names(51)],
            "urls": [{"value": f"https://{h}/"} for h in names(51)]}.items()],
    "person.maigret": [(Entity("username", "a"), tool("maigret", "\n".join(
        f"[+] S{i}: https://h{i}.example.com/a" for i in range(3001))))],
    "person.pgp": [(Entity("email", "a@example.com"), http(pgp_key(51)))],
    "person.sanctions": [(WIKI, lambda ctx: None)],
    "person.wikidata": [(WIKI, http(wikidata))],
}
# Nothing in their answer is a list of more than one thing, or it is left to the comparison (volatile).
NO_LIST = {"person.btc_explorer": "single values",
           "infra.hashlookup": "parents and children are volatile, their number is compared"}


def watchable() -> set[str]:
    """What a watch may repeat: see ``watch.add``."""
    return {n for n, m in REGISTRY.items() if m.level == "passive" and "*" not in m.volatile_attrs
            and not m.input_types <= {"file", "image"}}


def test_every_module_is_here() -> None:
    assert watchable() == OVER.keys() | NO_LIST.keys()
    assert {"hashlookup.parents", "hashlookup.children"} <= set(REGISTRY["infra.hashlookup"].volatile_attrs)
    assert "ripestat.routing_history" in REGISTRY["infra.ripestat"].volatile_attrs


@pytest.mark.parametrize(("name", "n"), [(k, i) for k, v in OVER.items() for i in range(len(v))])
async def test_one_more_than_the_limit(name: str, n: int, monkeypatch: pytest.MonkeyPatch) -> None:
    entity, setup = OVER[name][n]
    monkeypatch.setattr(crtsh_cert, "parse_cert", lambda raw: SimpleNamespace(
        sha256=SHA, sha1="b" * 40, serial="1", dn=lambda which: "x", not_before="", not_after="",
        self_issued=False, is_ca=False, dns_names=names(501), subject={}, ip_addresses=[], emails=[]))
    hit = SimpleNamespace(list="UN", ref="1", score=90, matched_name="Kim", list_date="", published="",
                          by="name", kind="person", name="Kim", program="", details={})
    monkeypatch.setattr(sanctions, "search", lambda *a: {"lists": [], "hits": [hit], "left_out": 1,
                                                         "not_checked": []})
    ctx = FakeContext(REGISTRY[name])
    setup(ctx)
    cut = cuts.begin()
    said = [f.code for f in [f async for f in REGISTRY[name]().run(ctx, entity)] if isinstance(f, LogEvent)]
    # the best matches of a search are an answer of their own, as long as nothing is called gone
    assert cut or "partial" in said or ("more_matches" in said and REGISTRY[name].history)
