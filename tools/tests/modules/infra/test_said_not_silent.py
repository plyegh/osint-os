"""Offline tests: a check that asked nothing says so, a busy source is not "nothing found", and the wrapped
tools are not told to do what we do not want (contract 0.9.0, D3 and D8)."""

from __future__ import annotations

import json

import pytest
from conftest import FakeContext, resp, run_module

from osint_os.core import testing
from osint_os.core.entities import Entity
from osint_os.core.module import BinResult, ModuleError
from osint_os.modules import REGISTRY
from osint_os.modules.infra.crtsh import CrtSh
from osint_os.modules.infra.crtsh_cert import CrtShCertificate
from osint_os.modules.infra.otx_pdns import OtxPassiveDns
from osint_os.modules.infra.theharvester import DEFAULT_SOURCES, SAFE_SOURCES, TheHarvester
from osint_os.modules.infra.urlscan import Urlscan
from osint_os.modules.infra.wayback import Wayback
from osint_os.modules.infra.waymore import SAFE_PROVIDERS, Waymore

DOM = Entity("domain", "example.com")
CERT = Entity("certificate", "sha256:" + "a" * 64)
HEADER = ["original", "timestamp", "mimetype", "statuscode"]


def ctx_for(module, route, **kw):
    """Every request gets ``route``."""
    ctx = FakeContext(module, **kw)

    async def do(method, url, params, max_bytes, payload):
        ctx.http.routes.clear()
        ctx.http.add(url, route, params)
        return await type(ctx.http)._do(ctx.http, method, url, params, max_bytes, payload)

    ctx.http._do = do
    return ctx


async def failure(module, route, entity=DOM, **kw) -> ModuleError:
    ctx = ctx_for(module, route, **kw)
    with pytest.raises(ModuleError) as err:
        await run_module(module, ctx, entity)
    return err.value


# ------------------------------------------------------------------ nothing asked
@pytest.mark.parametrize(("name", "type_", "value", "code"), [
    ("person.github", "username", "jane_doe", "not_a_name_there"),
    ("person.github", "username", "a.b", "not_a_name_there"),
    ("person.github", "username", "x" * 40, "not_a_name_there"),
    ("person.github", "username", "홍길동", "not_a_name_there"),
    ("person.bluesky", "username", "alice", "not_a_name_there"),
    ("person.gitxray", "url", "https://example.com/a/b", "other_site"),
    ("person.btc_explorer", "crypto_address", "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
     "not_a_name_there"),
    ("person.sanctions", "keyword", "???", "not_a_name_there"),
    ("infra.hashlookup", "hash", "a" * 128, "not_a_name_there"),
    ("infra.crtsh_cert", "certificate", "something else", "not_a_name_there"),
    ("infra.gleif", "organization", "A", "not_a_name_there"),
    ("infra.gleif", "organization", "A " * 150, "text_too_long"),
])
async def test_nothing_asked_is_said(name, type_, value, code):
    ctx = FakeContext(REGISTRY[name])
    r = await run_module(REGISTRY[name], ctx, Entity(type_, value))
    assert not ctx.http.calls and not ctx.dns.calls and not ctx.bin_calls and not r.relations
    assert [(x.level, x.code) for x in r.logs] == [("info", code)]


# ------------------------------------------------------------------ busy
@pytest.mark.parametrize(("module", "entity"), [(Wayback, DOM), (CrtSh, DOM), (CrtShCertificate, CERT)])
@pytest.mark.parametrize("status", [429, 500, 502, 503, 504, 522])
async def test_a_busy_source_says_so(module, entity, status):
    e = await failure(module, resp("<html>", status=status), entity)
    assert e.code == "rate_limited" and "busy" in str(e) and "try again later" in str(e)
    assert "asks to wait" not in str(e)


@pytest.mark.parametrize(("value", "words"), [
    ("20", None), ("31", "wait 1 min"), ("3600", "wait 60 min"), ("9" * 30, "more than a day"),
    ("soon", None), ("-5", None)])
async def test_a_longer_wait_is_named(value, words):
    for module in (Wayback, CrtSh):
        text = str(await failure(module, resp("", status=429, headers={"Retry-After": value})))
        assert words in text if words else "asks to wait" not in text


@pytest.mark.parametrize("module", [Wayback, CrtSh])
async def test_strange_answers_are_not_nothing(module):
    for route in (resp("nope", status=404), resp("<html>overloaded</html>"), resp("")):
        await failure(module, route)
    assert "busy" in str(await failure(module, resp("<html>overloaded</html>")))


async def test_nothing_found_only_after_a_real_answer():
    for module, body in ((Wayback, []), (Wayback, [HEADER]), (CrtSh, [])):
        r = await run_module(module, ctx_for(module, resp(body)), DOM)
        assert not r.entities and [x.code for x in r.logs] == ["no_result"] and len(r.evidence) == 1


# ------------------------------------------------------------------ OTX and urlscan
async def test_otx_needs_a_key():
    assert OtxPassiveDns.requires_secrets == ("otx_api_key",) and "key" in OtxPassiveDns.description
    ctx = FakeContext(OtxPassiveDns)
    with pytest.raises(ModuleError) as err:
        await run_module(OtxPassiveDns, ctx, DOM)
    assert err.value.code == "needs_key" and not ctx.http.calls
    for route, code in ((resp({"detail": "Please authenticate"}, status=429), "needs_key"),
                        (resp({"detail": "no"}, status=403), "needs_key"),
                        (resp({"detail": "slow down"}, status=429), "rate_limited"),
                        (resp("x", status=500), "error")):
        e = await failure(OtxPassiveDns, route, secrets={"otx_api_key": "s3cret"})
        assert e.code == code and "s3cret" not in str(e)


async def test_otx_sends_the_key_as_a_header_only():
    url = "https://otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns"
    ctx = testing.FakeContext(OtxPassiveDns, secrets={"otx_api_key": "s3cret"},
                              http={url: (200, {}, b'{"passive_dns": []}')})
    await testing.collect(OtxPassiveDns(), ctx, DOM)
    assert ctx.http.calls[0].headers == {"X-OTX-API-KEY": "s3cret"} and ctx.http.calls[0].url == url


async def test_urlscan_names_the_time_it_searched():
    body = {"results": [], "has_more": False, "search_date_limit_days": 30}
    r = await run_module(Urlscan, ctx_for(Urlscan, resp(body)), DOM)
    assert [x.code for x in r.logs] == ["recent_only"] and "last 30 days" in r.logs[0].message
    for bad in ("30", True, 0, -1, 1.5, 10**9, None, [30], "<b>"):
        r = await run_module(Urlscan, ctx_for(Urlscan, resp({**body, "search_date_limit_days": bad})), DOM)
        assert not r.logs, bad
    del body["search_date_limit_days"]
    assert not (await run_module(Urlscan, ctx_for(Urlscan, resp(body)), DOM)).logs


# ------------------------------------------------------------------ wrapped tools
async def _argv(module, tool, **settings) -> list[str]:
    ctx = FakeContext(module, settings={"modules": {module.name: settings}})
    ctx.bins[tool] = BinResult(0, b"https://example.com/", b"")
    await run_module(module, ctx, DOM)
    return ctx.bin_calls[0]["argv"]


async def test_waymore_does_not_ask_common_crawl():
    for settings in ({}, {"providers": ["wayback", "commoncrawl"], "commoncrawl_collections": 5}):
        argv = await _argv(Waymore, "waymore", **settings)
        # in waymore 6.1 ``--providers`` overrides ``-xcc``: both have to be right
        assert "-xcc" in argv and "-lcc" not in argv
        assert "commoncrawl" not in argv[argv.index("--providers") + 1]
    assert "commoncrawl" not in SAFE_PROVIDERS and "Common Crawl" not in Waymore.description


async def test_theharvester_stays_passive():
    """duckduckgosearch.py of 4.11.1 opens the addresses in the answer: they can be the target's."""
    argv = await _argv(TheHarvester, "theHarvester",
                       sources=["crtsh", "duckduckgo", "otx", "commoncrawl"])
    assert argv == ["theHarvester", "-d", "example.com", "-b", "crtsh", "-l", "500", "-q"]
    assert not {"duckduckgo", "otx", "commoncrawl"} & {*SAFE_SOURCES, *DEFAULT_SOURCES}
    assert set(DEFAULT_SOURCES) <= set(SAFE_SOURCES) and "example.com" not in json.dumps(SAFE_SOURCES)


# ------------------------------------------------------------------ Korean business registration numbers
@pytest.mark.parametrize("name", ["infra.gleif", "infra.gdelt_news", "infra.org_registry_links",
                                  "person.wikidata", "person.sanctions"])
@pytest.mark.parametrize(("type_", "value", "words"), [
    ("organization", "124-81-00998", "are not known there"), ("keyword", "124-81-00999", "no valid Korean"),
    ("keyword", "000-00-00000", "no valid Korean")])
async def test_a_business_number_is_not_searched_as_a_name(name, type_, value, words):
    cls = REGISTRY[name]
    if type_ not in cls.input_types:
        pytest.skip("never asked")
    ctx = FakeContext(cls)
    r = await run_module(cls, ctx, Entity(type_, value))
    assert not ctx.http.calls and not r.entities
    code = "business_not_asked" if type_ == "organization" else "business_invalid"
    assert [x.code for x in r.logs] == [code] and words in r.logs[0].message


async def test_a_domain_is_seldom_a_newspaper_or_a_handle():
    r = await run_module(REGISTRY["infra.gdelt_news"], ctx_for(REGISTRY["infra.gdelt_news"], resp({})), DOM)
    assert not r.logs
    sky = ctx_for(REGISTRY["person.bluesky"], resp({"message": "Profile not found"}, status=400))
    assert not (await run_module(REGISTRY["person.bluesky"], sky, DOM)).logs
