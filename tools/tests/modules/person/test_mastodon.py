"""person.mastodon, offline. The fixtures follow the documentation of the API; the people are made up."""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx
import pytest
from conftest import FakeContext, resp, run_module

from osint_os.config import load_config
from osint_os.core import cuts, net
from osint_os.core.egress import EgressPolicy
from osint_os.core.entities import Entity
from osint_os.core.module import EgressDenied, ModuleError
from osint_os.modules.person.mastodon import Mastodon

HOST = "social.example.org"
PAGE = f"https://{HOST}/@Gildong"
API = f"https://{HOST}/api/v1/accounts/"
ACC = f"account:{PAGE}"
FIXTURES = Path(__file__).parent / "fixtures"
USER = json.loads((FIXTURES / "mastodon_account.json").read_bytes())
POSTS = json.loads((FIXTURES / "mastodon_statuses.json").read_bytes())
QUERY = {"limit": "40", "exclude_reblogs": "true"}


async def ask(user=USER, posts=POSTS, entity=None, acct="Gildong", **kw):
    ctx = FakeContext(Mastodon, target_host=HOST)
    ctx.http.add(API + "lookup", user if not isinstance(user, dict) else resp(user, **kw), {"acct": acct})
    ctx.http.add(API + "109244/statuses", posts if not isinstance(posts, list) else resp(posts), QUERY)
    return ctx, await run_module(Mastodon, ctx, entity or Entity("url", PAGE))


def certainty(r, dst):
    return {x.attrs.get("certainty") for x in r.relations if (x.src, x.dst) == (ACC, dst)}


async def test_profile_and_posts():
    ctx, r = await ask()
    assert len(ctx.http.calls) == 2 and len(r.evidence) == 2 and not r.logs
    got = r.get("account", PAGE).attrs
    assert got["display_name"] == "Hong <b>Gildong</b> :blob:" and got["site"] == HOST      # no HTML there
    assert got["bio"] == "Security & tea.\nWorks with @friend\n\n#ctf"
    assert got["created_at"] == "2022-11-05T00:00:00Z"
    assert (got["followers"], got["following"], got["posts_count"]) == (120, 80, 950)
    assert got["fields"][0] == {"name": "Site", "value": "https://gildong.kr",
                                "verified_at": "2024-02-03T04:05:06Z"}
    assert got["fields"][3] == {"name": "Pronouns", "value": "they/them"}
    assert got["posts"] == [
        {"date": "2026-12-01T10:20:30Z", "url": PAGE + "/3",
         "text": "Talk at https://conf.example.org/2026/talks\n<script>alert(1)</script>\n\nSee you"},
        {"date": "2026-11-30T14:30:00Z", "url": PAGE + "/2", "text": "[food] Kimchi", "media": 2}]
    # the server says it checked; that is only its word
    assert certainty(r, "url:https://gildong.kr/") == {"one_way"}
    assert certainty(r, "account:https://github.com/gildong") == {"one_way"}
    [proof] = [x.attrs for x in r.relations if x.dst == "url:https://gildong.kr/"]
    assert proof["checked_by"] == HOST and proof["verified_at"] == "2024-02-03T04:05:06Z"
    assert not any("friend" in e.value for e in r.entities)         # another person
    assert ("username:gildong", ACC) in r.rels("has_account") and (f"url:{PAGE}", ACC) in r.rels("mentions")


async def test_account_as_input_and_a_link_back():
    led = Entity("account", PAGE, attrs={"claimed_by": "https://github.com/gildong"})
    _ctx, r = await ask(entity=led)
    assert certainty(r, "account:https://github.com/gildong") == {"both_ways"}
    assert r.get("account", PAGE).id == led.id


async def test_the_network_rules_know_the_host_of_the_url(monkeypatch):
    asked = []

    def server(request):
        asked.append(str(request.url))
        body = json.dumps(POSTS if "statuses" in str(request.url) else USER).encode()
        return httpx.Response(200, stream=httpx.ByteStream(body))

    async def no_check(self, host, port):
        return None

    monkeypatch.setattr(EgressPolicy, "check_resolved", no_check)
    monkeypatch.setattr(EgressPolicy, "check_peer", lambda self, addr: None)
    shared = net.SharedNet(load_config(), transport=httpx.MockTransport(server))
    try:
        ctx, entity = FakeContext(Mastodon), Entity("url", PAGE)
        ctx.http = net.PolicyHttpClient(shared, EgressPolicy.for_module(Mastodon, entity), 1.0)
        r = await run_module(Mastodon, ctx, entity)
    finally:
        await shared.aclose()
    assert len(r.get("account", PAGE).attrs["posts"]) == 2
    assert asked == [API + "lookup?acct=Gildong", API + "109244/statuses?limit=40&exclude_reblogs=true"]


async def test_account_whose_host_the_network_rules_do_not_allow():
    ctx = FakeContext(Mastodon)
    refusal = EgressDenied(f"x: host '{HOST}' is not declared in Module.hosts")
    ctx.http.add(API + "lookup", refusal, {"acct": "Gildong"})
    ctx.target_host = HOST
    with pytest.raises(ModuleError, match="as a url") as e:
        await run_module(Mastodon, ctx, Entity("account", PAGE))
    assert e.value.code == "blocked"


@pytest.mark.parametrize("flag", [{"noindex": True}, {"discoverable": False}])
async def test_opted_out(flag):
    ctx, r = await ask({**USER, **flag})
    got = r.get("account", PAGE).attrs
    assert len(ctx.http.calls) == 1 and "posts" not in got and got["bio"]
    assert got["opted_out_of_search"] is True
    assert [x.code for x in r.logs] == ["posts_opted_out"] and "opted out" in r.logs[0].message


async def test_not_opted_out_when_nothing_is_said():
    ctx, _r = await ask({**USER, "discoverable": None, "noindex": False})
    assert len(ctx.http.calls) == 2


async def test_missing_fields():
    _ctx, r = await ask({"id": 109244, "acct": "gildong"}, [{}, {"content": "<p>hi</p>"}, "junk", None])
    got = r.get("account", PAGE).attrs
    assert got["posts"] == [{"text": "hi"}]
    assert not got.keys() & {"bio", "fields", "created_at", "followers", "display_name", "avatar_url"}
    _ctx, r = await ask(posts=[])
    assert "posts" not in r.get("account", PAGE).attrs and "no public post" in r.logs[0].message


async def test_hostile_fields():
    fields = [{"name": "a", "value": v, "verified_at": "yes"} for v in (
        '<a href="javascript:alert(1)">x</a>', '<a href="http://[bad">x</a>',
        '<a href="https://wa.me/821012345678">',
        "https://plain.example.org/x", {"a": 1}, None)] + ["junk", 5]
    _ctx, r = await ask({**USER, "fields": fields, "note": ["x"], "display_name": "\ud800\x00\x1b[31m",
                         "avatar": 5, "followers_count": "9", "created_at": "9999-99-99",
                         "statuses_count": -1, "moved": {"url": "https://new.example.org/@Gildong2"}}, [
        {"content": "\ud83d" + "<script>steal()</script>ok", "created_at": "0001-01-01T00:00:00+23:00",
         "url": "javascript:alert(1)", "uri": 5, "media_attachments": "x"},
        {"content": "boost", "reblog": {"id": 1}}, {"content": "for friends", "visibility": "private"},
        {"content": "by somebody else", "account": {"id": "1"}}, {"content": "<" * 100_000}])
    got = r.get("account", PAGE).attrs
    assert got["posts"][0] == {"text": "?ok"} and len(got["posts"]) == 2
    assert len(got["posts"][1]["text"]) == 300
    json.dumps(got, ensure_ascii=False).encode()                    # it can be stored
    assert "\x1b" not in got["display_name"]
    assert not got.keys() & {"avatar_url", "followers", "created_at", "bio"}
    assert r.values("url") == {"https://plain.example.org/x"}
    assert certainty(r, "url:https://plain.example.org/x") == {"one_way"}
    assert got["moved_to"] == "https://new.example.org/@Gildong2" and got["moved_to"] in r.values("account")


async def test_limits():
    many = [{**POSTS[0], "id": str(i), "content": f"<p>{i} " + "x" * 900} for i in range(60)]
    row = {"value": "", "verified_at": None}
    noted = cuts.begin()
    fields = [{**row, "name": str(i)} for i in range(30)]
    _ctx, r = await ask({**USER, "fields": fields, "note": "y" * 5000}, many)
    got = r.get("account", PAGE).attrs
    assert len(got["posts"]) == len(got["fields"]) == 20 and len(got["bio"]) == 1000
    assert all(len(x["text"]) == 300 and x["text"].endswith("…") for x in got["posts"])
    assert {cap for cap, _about in noted} == {20, 40}
    start = time.monotonic()
    await ask(posts=[{"content": "<a href=x " * 10_000} for _ in range(40)])
    assert time.monotonic() - start < 5
    _ctx, r = await ask(posts=resp(b"[" + b" " * 5_000_001))
    assert r.values("account") and [(x.code, x.about) for x in r.logs] == [("partial", ("posts",))]
    with pytest.raises(ModuleError, match="size limit"):
        await ask(resp(b" " * 1_000_001))


@pytest.mark.parametrize(("status", "code"), [(401, "blocked"), (403, "blocked"), (429, "rate_limited"),
                                              (500, "error")])
async def test_refused(status, code):
    with pytest.raises(ModuleError) as e:
        await ask(resp({"error": "x"}, status=status))
    assert e.value.code == code
    _ctx, r = await ask(posts=resp({"error": "x"}, status=status))
    assert r.get("account", PAGE).attrs["bio"]                      # the profile stays
    assert [(x.code, x.about) for x in r.logs] == [("partial", ("posts",))]


@pytest.mark.parametrize("status", [404, 410])
async def test_unknown_account(status):
    _ctx, r = await ask(resp({"error": "Record not found"}, status=status))
    assert not r.entities and [x.code for x in r.logs] == ["no_result"]


@pytest.mark.parametrize("answer", ["<html>", [], {}, {"id": "../../x", "acct": "gildong"},
                                    {"id": "1", "acct": "other"},
                                    {"id": "1", "acct": "gildong@evil.org"}, {"id": True, "acct": "gildong"}])
async def test_strange_answer(answer):
    with pytest.raises(ModuleError):
        await ask(resp(answer))


async def test_suspended_account():
    ctx, r = await ask({**USER, "suspended": True})
    assert len(ctx.http.calls) == 1 and r.get("account", PAGE).attrs["status"] == "suspended"
    assert [x.code for x in r.logs] == ["posts_not_read"]


async def test_copy_of_an_account_of_another_server():
    page = f"https://{HOST}/@Gildong@Other.example.net"
    ctx, r = await ask({**USER, "acct": "gildong@other.example.net"}, entity=Entity("url", page),
                       acct="Gildong@other.example.net")
    copy = r.get("account", f"https://{HOST}/@Gildong@other.example.net")
    own = r.get("account", "https://other.example.net/@Gildong")
    assert copy.attrs["copy_of_account_at"] == "other.example.net" and copy.attrs["posts"]
    assert "bio" not in own.attrs and "posts" not in own.attrs      # this server cannot speak for the other
    assert (copy.id, own.id) in r.rels("mentions") and [x.code for x in r.logs] == ["copy_of_account"]
    assert all(HOST in c[1] for c in ctx.http.calls)
    # its own accounts can be written that way too
    _ctx, r = await ask(entity=Entity("url", f"{PAGE}@{HOST}"))
    assert r.get("account", PAGE).attrs["posts"] and not r.logs


async def test_a_server_that_sends_visitors_on():
    _ctx, r = await ask(resp(USER, final_url="https://elsewhere.example.net/api/v1/accounts/lookup"))
    assert not r.entities and [x.code for x in r.logs] == ["partial"]
    assert "https://elsewhere.example.net/@Gildong" in r.logs[0].message


@pytest.mark.parametrize("entity", [
    Entity("url", f"https://{HOST}/"), Entity("url", PAGE + "/123"), Entity("url", f"https://{HOST}/@a%2f..%2fb"),
    Entity("url", f"https://{HOST}/@a@b"), Entity("url", f"https://{HOST}/@" + "a." * 1500),
    Entity("url", "https://medium.com/@gildong"), Entity("url", "https://github.com/gildong"),
    Entity("account", "Hong Gildong (Telegram)")])
async def test_other_addresses_are_not_asked(entity):
    ctx = FakeContext(Mastodon, target_host=HOST)
    r = await run_module(Mastodon, ctx, entity)
    assert not ctx.http.calls and [x.code for x in r.logs] == ["other_site"]


async def test_several_claims_on_an_account():
    led = Entity("account", PAGE, attrs={"claimed_by": ["https://a.example/", "https://github.com/gildong"]})
    _ctx, r = await ask(entity=led)
    assert certainty(r, "account:https://github.com/gildong") == {"both_ways"}
