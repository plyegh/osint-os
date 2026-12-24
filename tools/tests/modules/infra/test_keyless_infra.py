"""Offline tests for the keyless modules gdelt_news, ripestat and tor_relay.

The answers follow the documented fields; they are written by hand, not recorded from the services.
"""

from __future__ import annotations

import pytest
from conftest import FakeContext, fixture_bytes, resp, run_module

from osint_os.core.entities import Entity
from osint_os.core.module import ModuleError
from osint_os.modules import REGISTRY
from osint_os.modules.infra import gdelt_news, ripestat, tor_relay
from osint_os.modules.infra.gdelt_news import GdeltNews, build_query
from osint_os.modules.infra.ripestat import RipeStat, public_asn, public_net
from osint_os.modules.infra.tor_relay import TorRelay

IP = Entity("ip", "8.8.8.8")


async def _code(module, ctx, entity) -> str:
    with pytest.raises(ModuleError) as err:
        await run_module(module, ctx, entity)
    return err.value.code


@pytest.mark.parametrize("m", [GdeltNews, RipeStat, TorRelay])
def test_metadata(m):
    assert m.level == "passive" and not m.requires_secrets and m.resolves_target is False
    assert m.title_ko and m.description_ko and len(m.hosts) == 1


# ------------------------------------------------------------------ gdelt
def gdelt(route, query, cap="25"):
    ctx = FakeContext(GdeltNews)
    ctx.http.add(gdelt_news.API, route,
                 {"query": query, "mode": "ArtList", "format": "json", "maxrecords": cap})
    return ctx


@pytest.mark.parametrize(("typ", "value", "query"), [
    ("organization", "Acme Corp", '"Acme Corp"'),
    ("keyword", "acme", "acme"),
    ("keyword", "에크미", "에크미"),
    ("keyword", "-sourcelang:spanish", '"sourcelang spanish"'),
    ("keyword", 'a" OR (domain:x.org) "b', '"a OR domain x.org b"'),
    ("keyword", '"()', ""),
    ("domain", "www.example.com", "domainis:example.com"),
    ("domain", "www.com", "domainis:www.com"),
])
def test_gdelt_query_has_no_foreign_operator(typ, value, query):
    assert build_query(Entity(typ, value)) == query


async def test_gdelt_articles():
    e = Entity("organization", "Acme Corp")
    r = await run_module(GdeltNews, gdelt(resp(fixture_bytes("gdelt_artlist.json")), '"Acme Corp"'), e)
    assert r.values("url") == {"https://news.example.com/2026/acme?id=1", "https://ko.example.net/1"}
    first = r.get("url", "https://news.example.com/2026/acme?id=1").attrs
    assert first["seen_in_news"] == "2026-12-20T10:15:00Z" and "\\" not in first["title"]
    assert "seen_in_news" not in r.get("url", "https://ko.example.net/1").attrs
    assert all(x.dst == e.id and x.kind == "mentions" and x.attrs["candidate"] for x in r.relations)
    assert any("left out 1" in x.message for x in r.logs) and len(r.evidence) == 1


async def test_gdelt_domain_and_cap():
    e = Entity("domain", "example.com")
    ctx = gdelt(resp(fixture_bytes("gdelt_artlist.json")), "domainis:example.com", "1")
    ctx.settings = {"modules": {"infra.gdelt_news": {"max_results": 1}}}
    r = await run_module(GdeltNews, ctx, e)
    assert len(r.entities) == 1 and len(r.rels("hosted_on")) == 1
    assert any("there may be more" in x.message for x in r.logs)


async def test_gdelt_nothing_is_not_a_failure():
    r = await run_module(GdeltNews, gdelt(resp("{}"), "acme"), Entity("keyword", "acme"))
    assert not r.entities and "no article" in r.logs[0].message


@pytest.mark.parametrize(("route", "code"), [
    (resp("Please limit requests to one every 5 seconds."), "rate_limited"),
    (resp("<html>The specified phrase is too short.</html>"), "bad_input"),
    (resp("Something broke"), "error"),
    (resp('{"articles": ['), "error"),
    (resp('{"error": "x"}'), "error"),
    (resp('{"articles": [{"url": "ftp://x"}]}'), "error"),
    (resp("{" + " " * 2_000_001), "error"),
    (resp("busy", status=429), "rate_limited"),
    (ModuleError("x", code="offline"), "offline"),
])
async def test_gdelt_failures(route, code):
    assert await _code(GdeltNews, gdelt(route, "acme"), Entity("keyword", "acme")) == code
    assert GdeltNews.rate_per_host == 0.2


async def test_gdelt_empty_text():
    ctx = FakeContext(GdeltNews)
    assert await _code(GdeltNews, ctx, Entity("keyword", '"()')) == "bad_input" and not ctx.http.calls


# ------------------------------------------------------------------ ripestat
OVERVIEW = {"resource": "8.8.8.0/24", "announced": True, "is_less_specific": True,
            "asns": [{"asn": 15169, "holder": "GOOGLE - Google LLC"}, {"asn": "x"}]}
HISTORY = {"by_origin": [
    {"origin": "3356", "prefixes": [{"prefix": "8.8.8.0/24", "timelines": [
        {"starttime": "2008-01-01T00:00:00", "endtime": "2009-01-01T00:00:00"},
        {"starttime": "2005-01-01T00:00:00", "endtime": "2006-01-01T00:00:00"}]}]},
    {"origin": "15169", "prefixes": [{"prefix": "8.8.8.0/24", "timelines": [
        {"starttime": "2010-01-01T00:00:00", "endtime": "2026-12-01T00:00:00"}]},
        {"prefix": "<b>", "timelines": [{"starttime": 1}]}]}]}
ABUSE = {"abuse_contacts": ["network-abuse@google.com", "not an address"], "authoritative_rir": "arin"}


def ripe(ctx, call, data, resource, status=200, **params):
    ctx.http.add(ripestat.API.format(call),
                 data if isinstance(data, Exception) else resp({"status": "ok", "data": data}, status=status),
                 {"resource": resource, **params})


async def test_ripestat_ip():
    ctx = FakeContext(RipeStat)
    ripe(ctx, "prefix-overview", OVERVIEW, "8.8.8.8/32")
    ripe(ctx, "routing-history", HISTORY, "8.8.8.0/24", max_rows="500")
    ripe(ctx, "abuse-contact-finder", ABUSE, "8.8.8.8/32")
    r = await run_module(RipeStat, ctx, IP)
    d = r.get("ip", "8.8.8.8").attrs["ripestat"]
    assert d["announced"] and d["prefix"] == "8.8.8.0/24" and d["registry"] == "arin"
    assert [x["origin"] for x in d["routing_history"]] == ["AS15169", "AS3356"]
    assert d["routing_history"][1]["first_seen"] == "2005-01-01T00:00:00"
    assert d["routing_history"][1]["last_seen"] == "2009-01-01T00:00:00"
    assert r.values("asn") == {"AS15169"} and r.values("netblock") == {"8.8.8.0/24"}
    assert r.values("email") == {"network-abuse@google.com"}
    assert r.rels("belongs_to") == {("ip:8.8.8.8", "netblock:8.8.8.0/24"),
                                    ("netblock:8.8.8.0/24", "asn:AS15169")}


async def test_ripestat_asn():
    ctx = FakeContext(RipeStat)
    ripe(ctx, "as-overview", {"holder": "RIPE-NCC-AS", "announced": True, "type": "as"}, "AS3333")
    ripe(ctx, "abuse-contact-finder", {"abuse_contacts": []}, "AS3333")
    r = await run_module(RipeStat, ctx, Entity("asn", "3333"))
    assert r.get("asn", "AS3333").attrs["ripestat"] == {"holder": "RIPE-NCC-AS", "announced": True}


async def test_ripestat_nothing_known_and_partial_failure():
    block = Entity("netblock", "8.8.8.0/24")
    ctx = FakeContext(RipeStat)
    ripe(ctx, "prefix-overview", {"resource": "8.8.8.0/24", "announced": False, "asns": []}, "8.8.8.0/24")
    ripe(ctx, "routing-history", {"by_origin": []}, "8.8.8.0/24", max_rows="500")
    ripe(ctx, "abuse-contact-finder", {"abuse_contacts": []}, "8.8.8.0/24")
    r = await run_module(RipeStat, ctx, block)
    assert len(r.entities) == 1 and "not announced" in r.logs[-1].message
    ripe(ctx, "routing-history", {}, "8.8.8.0/24", status=500, max_rows="500")
    r = await run_module(RipeStat, ctx, block)
    assert "routing_history" not in r.entities[0].attrs["ripestat"]
    assert r.logs[-1].level == "warning" and "routing-history" in r.logs[-1].message


async def test_ripestat_failures():
    ctx = FakeContext(RipeStat)
    ripe(ctx, "prefix-overview", ModuleError("x", code="offline"), "8.8.8.8/32")
    assert await _code(RipeStat, ctx, IP) == "offline" and len(ctx.http.calls) == 1
    ctx = FakeContext(RipeStat)
    ripe(ctx, "prefix-overview", {"resource": "1.1.1.0/24", "announced": True}, "8.8.8.8/32")
    ripe(ctx, "routing-history", {}, "8.8.8.8/32", status=500, max_rows="500")
    ctx.http.add(ripestat.API.format("abuse-contact-finder"), resp({"status": "maintenance", "data": {}}),
                 {"resource": "8.8.8.8/32"})
    with pytest.raises(ModuleError, match="not about this address"):
        await run_module(RipeStat, ctx, IP)


@pytest.mark.parametrize(("typ", "value"), [
    ("ip", "10.0.0.1"), ("ip", "100.64.0.1"), ("ip", "224.0.0.1"), ("ip", "240.0.0.1"), ("ip", "fe80::1"),
    ("ip", "fec0::1"), ("ip", "64:ff9b::a00:1"), ("ip", "::ffff:10.0.0.1"), ("netblock", "192.168.0.0/16"),
    ("netblock", "2001:db8::/32"), ("netblock", "0.0.0.0/0"), ("asn", "64512"), ("asn", "4200000001"),
    ("asn", "0"), ("asn", "9999999999")])
async def test_ripestat_never_sends_private_or_reserved(typ, value):
    ctx = FakeContext(RipeStat)
    r = await run_module(RipeStat, ctx, Entity(typ, value))
    assert not ctx.http.calls and not r.entities and [x.code for x in r.logs] == ["private_not_sent"]


TAKES_ADDRESSES = [m for m in REGISTRY.values() if m.name.startswith("infra.")
                   and m.input_types & {"ip", "netblock"}]


@pytest.mark.parametrize("m", TAKES_ADDRESSES, ids=lambda m: m.name)
async def test_no_module_sends_a_private_address(m):
    values = [("ip", x) for x in (
        "10.0.0.1", "192.168.1.5", "127.0.0.1", "169.254.1.1", "224.0.0.1", "100.64.0.1", "240.0.0.1", "::1",
        "fd00::1", "fec0::1", "::ffff:10.0.0.1", "2002:c0a8:105::1", "64:ff9b::c0a8:105", "::c0a8:105")]
    values += [("netblock", x) for x in ("10.0.0.0/8", "192.168.0.0/16", "fd00::/8", "0.0.0.0/0")]
    for typ, value in values:
        if typ not in m.input_types:
            continue
        ctx = FakeContext(m, secrets={x: "k" for x in m.requires_secrets})
        r = await run_module(m, ctx, Entity(typ, value))
        assert not ctx.http.calls and not ctx.dns.calls and not r.entities, value
        assert [x.code for x in r.logs] == ["private_not_sent"], value


def test_every_infra_module_with_addresses_is_covered():
    assert {m.name for m in TAKES_ADDRESSES} >= {
        "infra.asn", "infra.internetdb", "infra.otx_pdns", "infra.ptr", "infra.rdap", "infra.ripestat",
        "infra.shodan_host", "infra.tor_relay"}


@pytest.mark.parametrize("text", ["x" * 81, "one two three four five six seven eight nine"])
async def test_gdelt_does_not_send_long_text(text):
    ctx = FakeContext(GdeltNews)
    r = await run_module(GdeltNews, ctx, Entity("keyword", text))
    assert not ctx.http.calls and [(x.level, x.code) for x in r.logs] == [("info", "text_too_long")]


def test_ripestat_public_resources():
    assert str(public_net("::ffff:8.8.8.8")) == "8.8.8.8/32"
    assert str(public_net("2001:4860::/32")) == "2001:4860::/32"
    assert public_asn(3333) and public_asn(213000) and not public_asn(65535)


# ------------------------------------------------------------------ tor relay
FP = "A" * 40


def onionoo(route, term):
    ctx = FakeContext(TorRelay)
    ctx.http.add(tor_relay.API, route, {"search": term, "fields": tor_relay.FIELDS})
    return ctx


def relays(*rows):
    return resp({"relays_published": "2026-12-23 10:00:00", "relays": list(rows), "bridges": []})


async def test_tor_relay_compares_whole_addresses():
    longer = {"nickname": "other", "fingerprint": "B" * 40, "or_addresses": ["8.8.8.80:9001", "8.8.8.88:443"],
              "exit_addresses": ["8.8.8.81"], "flags": ["Exit"]}
    r = await run_module(TorRelay, onionoo(relays(longer), "8.8.8.8"), IP)
    assert not r.entities and "no relay" in r.logs[0].message and "2026-12-23" in r.logs[0].message
    right = {"nickname": "x", "fingerprint": FP, "or_addresses": ["8.8.8.8:9001"], "flags": ["Running"],
             "running": True, "contact": "a\x00b"}
    r = await run_module(TorRelay, onionoo(relays(longer, right), "8.8.8.8"), IP)
    tor = r.get("ip", "8.8.8.8").attrs["tor"]
    assert tor["count"] == 1 and tor["exit"] is False and tor["relays"][0]["fingerprint"] == FP
    assert tor["relays"][0]["contact"] == "ab"


async def test_tor_relay_exit_address_and_ipv6():
    row = {"nickname": "x", "fingerprint": FP, "or_addresses": ["1.1.1.1:443", "[2001:4860::1]:443"],
           "exit_addresses": ["8.8.8.8"]}
    r = await run_module(TorRelay, onionoo(relays(row), "8.8.8.8"), IP)
    tor = r.get("ip", "8.8.8.8").attrs["tor"]
    assert tor["exit"] and not tor["relays"][0]["accepts_connections_here"]
    r = await run_module(TorRelay, onionoo(relays(row), "[2001:4860::1]"), Entity("ip", "2001:4860::1"))
    assert r.get("ip", "2001:4860::1").attrs["tor"]["exit"] is False


async def test_tor_relay_failures_and_private():
    for route, code in ((resp({"x": 1}), "error"), (resp("[]"), "error"), (resp("<html>"), "error"),
                        (resp("", status=503), "error"), (resp("", status=429), "rate_limited")):
        if not route.body:
            route.body = b"x"
        assert await _code(TorRelay, onionoo(route, "8.8.8.8"), IP) == code
    ctx = FakeContext(TorRelay)
    assert not (await run_module(TorRelay, ctx, Entity("ip", "10.0.0.1"))).entities and not ctx.http.calls
