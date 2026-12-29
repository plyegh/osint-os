"""2.0.0: what two AIs could not tell from the answers of 1.7.0."""
from __future__ import annotations

import pytest

from osint_os.ai.policy import PolicyGateway
from osint_os.api import list_modules
from osint_os.core import ai_notes
from osint_os.core.backlinks import same_address
from osint_os.core.entities import Entity, LogEvent
from osint_os.core.findings import said_by_ai
from osint_os.core.leads import leads
from osint_os.core.registry import local_only
from osint_os.modules import REGISTRY

from .conftest import DirectDummy, PassiveDummy, ResolvingDummy, unwrap
from .test_page_files import A, B, _html, _open, site  # noqa: F401 - a fixture
from .test_v170_review import _fact, _record, known  # noqa: F401 - a fixture

MASTO = "https://social.example.net/@kim"
JSON = {"content-type": "application/json"}


async def _call(gw: PolicyGateway, tool: str, **args):
    res = await gw.call("mcp:claude", tool, {"case": "c1", **args})
    assert res["ok"], res
    return unwrap(res["data"])


# ------------------------------------------------------------------------------- nothing found, or not run
async def test_who_found_nothing_and_who_was_not_run(make_gw, make_case, monkeypatch) -> None:
    async def silent(self, ctx, entity):
        return
        yield

    async def not_asked(self, ctx, entity):
        yield LogEvent("info", "not of this kind", "other_site")
    monkeypatch.setattr(PassiveDummy, "run", silent)
    monkeypatch.setattr(ResolvingDummy, "run", not_asked)
    monkeypatch.setattr(ResolvingDummy, "resolves_target", False)
    make_case("c1")
    gw = make_gw()
    d = await _call(gw, "run_passive", input="example.com")
    assert d["nothing_found"] == ["test.passive"]
    assert d["not_checked"] == [{"module": "test.resolving", "why": "other_site"}]
    d = await _call(gw, "pivot_passive", entity_id="domain:example.com", modules=["test.passive"])
    assert d["nothing_found"] == ["test.passive"] and "not_checked" not in d
    monkeypatch.setattr(PassiveDummy, "requires_secrets", ("some_key",))
    d = await _call(gw, "run_passive", input="example.com", modules=["test.passive"])
    assert d["not_checked"] == [{"module": "test.passive", "why": "needs_key"}] and "nothing_found" not in d


async def test_no_such_account_key_or_profile(site) -> None:  # noqa: F811
    gw, *_ = site                                       # every address answers 404
    d = await _call(gw, "run_passive", input="podowol", type="username", modules=["person.github"])
    assert d["nothing_found"] == ["person.github"]
    assert "no public account" in d["notes"][0]["message"] and "404" in d["notes"][0]["message"]
    d = await _call(gw, "run_passive", input="kim@example.org", modules=["person.gravatar", "person.pgp"])
    assert sorted(d["nothing_found"]) == ["person.gravatar", "person.pgp"]


# ------------------------------------------------------------------------------- sources that answered 404
async def test_a_source_that_answered_404(known) -> None:  # noqa: F811
    gw, opener, pages = known
    gone, other, never, moved = f"{A}/gone", f"{A}/also-gone", f"{A}/never", f"{B}/moved"
    pages[moved] = (302, {"location": f"{B}/nowhere"}, b"")
    pages[f"{B}/nowhere"] = (404, {"content-type": "text/html"}, b"<p>not here")
    pages[f"{B}/old"] = (410, {"content-type": "text/html"}, b"<p>gone for good")
    for url in (gone, other, moved, f"{B}/old"):        # two of them with the same bytes
        assert (await _open(gw, url))["data"]["access"] == "not_found"
    fact = _fact(f"no such account\n{gone}", sources=[other, moved, f"{B}/nowhere", f"{B}/old", never])
    d = await _record(gw, facts=[fact])
    [f] = d["facts"]
    assert f["source_missing"] == [gone, other, moved, f"{B}/nowhere", f"{B}/old"]
    assert f["source_not_seen"] == [never]
    assert "only support" in d["missing_note"] and "never opened" in d["source_note"]
    with opener() as c:
        [note] = c.store.notes()
    assert note["text"].split("\n")[1:] == [
        f"{gone} (HTTP 404)", f"{other} (HTTP 404)", f"{moved} (HTTP 404)", f"{B}/nowhere (HTTP 404)",
        f"{B}/old (HTTP 410)", f"{never} [source_not_seen]"]
    assert note["source_not_seen"] == [never] and f"{gone} (HTTP 404)" in said_by_ai(note, True)["text"]
    [again] = (await _record(gw, facts=[fact]))["facts"]
    assert again["recorded"] == "already there" and again["note"] == f["note"]
    pages[gone] = _html("<p>here now")                  # there is a page now: the mark goes
    await _open(gw, gone)
    [again] = (await _record(gw, facts=[fact]))["facts"]
    assert again["note"] == f["note"] and gone not in again["source_missing"]
    with opener() as c:
        assert c.store.notes()[0]["text"].split("\n")[1] == gone


def test_marks_of_old_and_new_notes() -> None:
    old = "[sure] x\nhttps://a.example/ [source_not_seen]"
    assert ai_notes.not_seen(old) == ["https://a.example/"]
    assert ai_notes.without_marks(old) == ai_notes.without_marks("[sure] x\nhttps://a.example/ (HTTP 404)")
    assert ai_notes.not_seen("[sure] x\nhttps://a.example/ (HTTP 404)") == []


# ------------------------------------------------------------------------------- better, and JavaScript
async def test_the_better_call_can_be_made_as_it_stands(site) -> None:  # noqa: F811
    gw, _, pages, _ = site
    pages[MASTO] = _html("<p>To use this web application, please enable JavaScript.")
    api = "https://social.example.net/api/v1/accounts/"
    pages[f"{api}lookup?acct=kim"] = (200, JSON, (
        b'{"id": "7", "acct": "kim", "display_name": "Kim", "url": "%s"}' % MASTO.encode()))
    d = (await _open(gw, MASTO))["data"]
    assert "render: true" in d["note"]                  # no script tag, but the page says it
    better = d["better"]
    assert better["tool"] == "run_passive" and "not a user name" in better["why"]
    res = await gw.call("mcp:claude", better["tool"], better["args"])
    assert res["ok"] and any(e["attrs"].get("display_name") == "Kim" for e in res["data"]["entities"]
                             if e["id"] == f"account:{MASTO}"), res
    assert "better" not in (await _open(gw, "https://social.example.net/@nobody"))["data"]


# ------------------------------------------------------------------------------- one address, two items
async def test_the_same_address_as_account_and_page(site) -> None:  # noqa: F811
    gw, opener, pages, _ = site
    page, account = f"url:{A}/Kim", f"account:{A}/kim"
    pages[f"{A}/Kim"] = _html("<p>me")
    with opener() as c:
        c.store.upsert_entity(Entity("account", f"{A}/kim", sources=["person.maigret"]))
        c.store.upsert_entity(Entity("url", f"{A}/kim/other", sources=["x"]))
    d = (await _open(gw, f"{A}/Kim"))["data"]
    assert d["entity_id"] == page and d["same_address"] == [account]
    rows = {x["id"]: x.get("same_address") for x in (await _call(gw, "graph_query"))["entities"]}
    assert rows[page] == [account] and rows[account] == [page] and rows[f"url:{A}/kim/other"] is None
    assert (await _call(gw, "entity_get", entity_id=account))["same_address"] == [page]
    with opener() as c:                                 # nothing was merged or written
        assert "same_address" not in c.entity(page) and len(c.entities(type="account")) == 1
        c.store.upsert_entity(Entity("url", f"http://www.{A[8:]}/Kim/", sources=["x"]))
        assert same_address(c.store, [page, "domain:x.example"]) == {
            page: [account, f"url:http://www.{A[8:]}/Kim/"]}


async def test_leads_know_that_the_account_was_opened(site) -> None:  # noqa: F811
    gw, opener, pages, _ = site
    pages[f"{A}/lee"], pages[f"{A}/down"] = _html("<p>me"), (500, {"content-type": "text/html"}, b"<p>x")
    names = ("lee", "none", "down", "new")
    with opener() as c:
        for x in names:
            c.store.upsert_entity(Entity("account", f"{A}/{x}", sources=["person.maigret"]))
    for x in names[:3]:                                 # read, not found, an error of the server
        await _open(gw, f"{A}/{x}")
    with opener() as c:
        rows = {x["entity_id"]: x.get("failed_before") for x in leads(c, web=True)["leads"]}
    assert rows == {f"account:{A}/new": None, f"account:{A}/down": "error"}


# ------------------------------------------------------------------------------- who gets the input
@pytest.fixture
def _real(monkeypatch) -> None:
    monkeypatch.setattr("osint_os.api.default_registry", lambda: REGISTRY)


async def test_who_gets_the_input_of_a_module(_real, make_gw) -> None:
    res = await make_gw().call("mcp:claude", "list_modules", {"type": "email"})
    asks = {x["name"]: x["asks"] for x in res["data"]}
    assert asks["person.pgp"] == ["keys.openpgp.org"] and "gravatar.com" in asks["person.gravatar"]
    assert "hash" in next(x["does"] for x in res["data"] if x["name"] == "person.gravatar")
    for m in list_modules():
        some = PolicyGateway._asks(m)
        assert some and len(some) <= 7 and (some == ["nobody"]) == local_only(REGISTRY[m["name"]]), m["name"]
    everything = await make_gw().call("mcp:claude", "list_modules", {})
    assert not any("asks" in x for x in everything["data"])


def test_who_gets_it_when_a_module_names_no_host(monkeypatch) -> None:
    by = {m["name"]: PolicyGateway._asks(m) for m in ({**x.info()} for x in (DirectDummy, ResolvingDummy))}
    assert by == {"test.direct": ["the site itself"], "test.resolving": ["DNS servers of the name"]}
