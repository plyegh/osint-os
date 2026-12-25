"""Offline tests for the keyless modules wikidata and bluesky (answers written from the documented fields)."""

from __future__ import annotations

import pytest
from conftest import FakeContext, resp, run_module

from osint_os.core.entities import Entity
from osint_os.core.module import ModuleError
from osint_os.modules.person import bluesky, wikidata
from osint_os.modules.person.bluesky import Bluesky
from osint_os.modules.person.wikidata import Wikidata, best_name, date, language_of


async def _code(module, ctx, entity) -> str:
    with pytest.raises(ModuleError) as err:
        await run_module(module, ctx, entity)
    return err.value.code


@pytest.mark.parametrize("m", [Wikidata, Bluesky])
def test_metadata(m):
    assert m.level == "passive" and not m.requires_secrets and m.resolves_target is False
    assert m.title_ko and m.description_ko and len(m.hosts) == 1


# ------------------------------------------------------------------ wikidata
def st(value, rank="normal", snaktype="value", **more):
    snak = {"snaktype": snaktype, **({"datavalue": {"value": value}} if snaktype == "value" else {})}
    return {"mainsnak": snak, "rank": rank, "type": "statement", **more}


def q(i):
    return {"entity-type": "item", "id": i}


SEARCH = {"search": [
    {"id": "Q42", "label": "Douglas Adams", "description": "English writer",
     "match": {"text": "Douglas Adams"}},
    {"id": "Q99", "label": "Douglas Adams", "description": "a ship"},
    {"id": "Q42|Q1", "label": "injected"}], "success": 1}
FACTS = {"entities": {
    "Q42": {"id": "Q42", "modified": "2026-12-01T00:00:00Z",
            "labels": {"en": {"language": "en", "value": "Douglas Adams"}},
            "aliases": {"en": [{"language": "en", "value": "Douglas Noel Adams"}]},
            "descriptions": {"en": {"language": "en", "value": "English writer"}},
            "claims": {
                "P31": [st(q("Q5"))],
                "P106": [st(q("Q1")), st(q("Q36180"), "preferred"), st(q("Q7"), "deprecated")],
                "P569": [st({"time": "+1952-03-11T00:00:00Z", "precision": 11})],
                "P570": [st(None, snaktype="somevalue")],
                "P2002": [st("dna")],
                "P856": [st("https://old.example.org", qualifiers={"P582": [{}]}), st("https://douglasadams.com"),
                         st("javascript:x")]}},
    "Q99": {"id": "Q99", "claims": {"P31": [st(q("Q11446"))]}}}, "success": 1}
NAMES = {"entities": {"Q36180": {"labels": {"en": {"value": "writer"}}}}, "success": 1}


def wiki(query, search, facts=None, names=None, *, ids="Q42|Q99", wanted="Q5|Q36180|Q1|Q11446", lang="en"):
    ctx = FakeContext(Wikidata)
    langs = "en" if lang == "en" else f"en|{lang}"
    base = {"format": "json"}

    def add(route, **params):
        ctx.http.add(wikidata.API, resp(route) if isinstance(route, dict) else route, {**base, **params})

    add(search, action="wbsearchentities", search=query, type="item", language=lang, uselang="en", limit="50")
    if facts is not None:
        add(facts, action="wbgetentities", ids=ids, props="info|labels|aliases|descriptions|claims",
            languages=langs)
    if names is not None:
        add(names, action="wbgetentities", ids=wanted, props="labels", languages=langs)
    return ctx


ITEM = "https://www.wikidata.org/wiki/Q42"


async def test_wikidata_candidate_never_touches_the_input():
    e = Entity("person", "Douglas Adams")
    r = await run_module(Wikidata, wiki(e.value, SEARCH, FACTS, NAMES), e)
    assert {x.type for x in r.entities} == {"url"}
    assert r.values("url") == {ITEM, "https://douglasadams.com/"}       # the ship is not a person
    a = r.get("url", ITEM).attrs
    assert a["match"] == {"score": 100, "matched_name": "Douglas Adams", "list": "Wikidata",
                          "list_date": "2026-12-01T00:00:00Z"}
    assert a["note"] == "possible match, check it"
    assert a["wikidata"]["occupations"] == ["writer", "Q1"] and a["wikidata"]["born"] == "1952-03-11"
    assert a["wikidata"]["x_username"] == ["dna"] and "died" not in a["wikidata"]
    assert r.rels("mentions") == {(e.id, f"url:{ITEM}")}


async def test_wikidata_types():
    r = await run_module(Wikidata, wiki("Douglas Adams", SEARCH, FACTS, NAMES),
                         Entity("keyword", "Douglas Adams"))
    assert len(r.rels("mentions")) == 2
    r = await run_module(Wikidata, wiki("Douglas Adams", SEARCH, FACTS, NAMES),
                         Entity("organization", "Douglas Adams"))
    assert r.rels("mentions") == {("organization:Douglas Adams", "url:https://www.wikidata.org/wiki/Q99")}


async def test_wikidata_keeps_candidates_without_details():
    r = await run_module(Wikidata, wiki("Douglas Adams", SEARCH, resp("x", status=500)),
                         Entity("person", "Douglas Adams"))
    assert len(r.rels("mentions")) == 2 and r.logs[0].level == "warning"
    assert r.get("url", ITEM).attrs["wikidata"]["description"] == "English writer"


async def test_wikidata_nothing_and_failures():
    e = Entity("person", "Nobody Here")
    r = await run_module(Wikidata, wiki(e.value, {"search": [], "success": 1}), e)
    assert not r.entities and "no item" in r.logs[0].message
    for route, code in (({"error": {"code": "ratelimited"}}, "rate_limited"),
                        ({"error": {"code": "x"}}, "error"),
                        ({}, "error"), (resp("x", status=429), "rate_limited"), (resp("<html>"), "error"),
                        ({"search": [{"id": 5}]}, "error")):
        assert await _code(Wikidata, wiki(e.value, route), e) == code
    assert await _code(Wikidata, FakeContext(Wikidata), Entity("person", "x")) == "bad_input"


async def test_wikidata_says_how_many_more_there_are():
    e = Entity("person", "John Smith")
    many = [{"id": f"Q{i}", "label": "John Smith"} for i in range(1, 51)]
    for found, words in ((many, "at least 45 more"), (many[:9], "4 more"), (many[:5], None)):
        answer = {"search": found, **({"search-continue": 50} if len(found) == 50 else {})}
        ids = "|".join(x["id"] for x in found[:7])
        r = await run_module(Wikidata, wiki(e.value, answer, {"entities": {}}, ids=ids), e)
        assert len(r.rels("mentions")) == 5 and "name_only" in [x.code for x in r.logs]
        more = [x.message for x in r.logs if x.code == "more_matches"]
        assert "partial" not in [x.code for x in r.logs]
        assert len(more) == (words is not None) and (not words or words in more[0])


async def test_wikidata_does_not_send_long_text():
    for text in ("x" * 81, "one two three four five six seven eight nine"):
        ctx = FakeContext(Wikidata)
        r = await run_module(Wikidata, ctx, Entity("keyword", text))
        assert not ctx.http.calls and [(x.level, x.code) for x in r.logs] == [("info", "text_too_long")]


async def test_wikidata_searches_in_the_language_of_the_name():
    e = Entity("person", "김연아")
    r = await run_module(Wikidata, wiki(e.value, {"search": []}, lang="ko"), e)
    assert not r.entities


def test_wikidata_helpers():
    assert [language_of(x) for x in ("Kim", "김", "かな漢字", "漢字", "Иван", "")] == [
        "en", "ko", "ja", "zh", "ru", "en"]
    assert best_name("ADAMS, Douglas", ["X", "Douglas Adams"]) == (100, "Douglas Adams")
    assert best_name("José", ["Jose"])[0] == 100 and best_name("a", []) == (0, "")
    assert date({"time": "+1952-00-00T00:00:00Z", "precision": 9}) == "1952"
    assert date({"time": "-0427-05-00T00:00:00Z", "precision": 10}) == "-0427-05"
    assert date({"time": "+1900-00-00T00:00:00Z", "precision": 7}) is None and date("x") is None


# ------------------------------------------------------------------ bluesky
def sky(actor, route):
    ctx = FakeContext(Bluesky)
    ctx.http.add(bluesky.API, route, {"actor": actor})
    return ctx


def profile(handle, **more):
    return resp({"did": "did:plc:abc123", "handle": handle, "displayName": "Alice\x00", "followersCount": 10,
                 "postsCount": True, "createdAt": "2024-01-01T00:00:00Z", **more})


async def test_bluesky_profile():
    route = profile("alice.bsky.social", labels=[{"val": "!no-unauthenticated"}],
                    links=[{"url": "https://alice.example/x", "title": "home"}, {"url": "javascript:x"}, 5])
    e = Entity("username", "@Alice.bsky.social")
    r = await run_module(Bluesky, sky("alice.bsky.social", route), e)
    a = r.get("account", "https://bsky.app/profile/alice.bsky.social").attrs
    assert a["did"] == "did:plc:abc123" and a["display_name"] == "Alice" and a["followers"] == 10
    assert "posts" not in a and "verified" not in a and a["asks_not_to_be_shown_logged_out"]
    assert r.values("url") == {"https://alice.example/x"} and not r.values("domain")
    assert len(r.rels("has_account")) == 1 and len(r.evidence) == 1


async def test_bluesky_domain_handle():
    r = await run_module(Bluesky, sky("alice.example", profile("alice.example")),
                         Entity("username", "alice.example"))
    assert r.values("domain") == {"alice.example"}
    r = await run_module(Bluesky, sky("alice.example", profile("handle.invalid")),
                         Entity("username", "alice.example"))
    assert not r.values("domain") and r.entities[0].attrs["handle_check_failed"]
    r = await run_module(Bluesky, sky("alice.example", profile("alice.example")),
                         Entity("domain", "alice.example"))
    assert r.rels("has_account") == {("domain:alice.example", "account:https://bsky.app/profile/alice.example")}


@pytest.mark.parametrize("name", ["alice", "al_ice.x", "a..b", "1.2"])
async def test_bluesky_asks_only_for_handles(name):
    ctx = FakeContext(Bluesky)
    r = await run_module(Bluesky, ctx, Entity("username", name))
    assert not ctx.http.calls and not r.entities and r.logs


async def test_bluesky_not_found_and_closed():
    e = Entity("username", "a.bsky.social")
    route = resp({"error": "InvalidRequest", "message": "Profile not found"}, status=400)
    r = await run_module(Bluesky, sky(e.value, route), e)
    assert not r.entities and "no profile" in r.logs[0].message
    r = await run_module(Bluesky, sky(e.value, resp({"error": "AccountTakedown", "message": "suspended"},
                                                    status=400)), e)
    assert r.entities[0].attrs["status"] == "suspended" and "suspended" in r.logs[0].message


@pytest.mark.parametrize(("route", "code"), [
    (resp({"error": "InvalidRequest", "message": "Error: actor must be valid"}, status=400), "error"),
    (resp("nope", status=400), "error"), (resp("x", status=404), "error"),
    (resp("x", status=429), "rate_limited"),
    (resp("<html>"), "error"), (resp({}), "error"), (profile("mallory.example"), "error"),
    (ModuleError("x", code="offline"), "offline")])
async def test_bluesky_failures(route, code):
    assert await _code(Bluesky, sky("a.bsky.social", route), Entity("username", "a.bsky.social")) == code
