"""C7: a passive module that sends the target's name to its DNS servers needs scope, an
investigator-entered name, or an approval (prompt injection -> DNS exfiltration, F2)."""
from __future__ import annotations

import json
import re

import pytest

from osint_os.modules import REGISTRY as REAL

from .conftest import ResolvingDummy, unwrap

SECRET = "x1234567.jane-doe.exfil.test"
V6 = "2001:db8:5832:3334::1"
M = "test.resolving"


async def _human(opener, text: str, **kw) -> None:
    with opener("c1") as c:
        async for _ in c.run(text, modules=["test.passive"], actor="gui", **kw):
            pass


async def _run(gw, text: str, actor: str = "ai:ollama", **kw):
    return await gw.call(actor, "run_passive", {"case": "c1", "input": text, "modules": [M], **kw})


@pytest.mark.parametrize("text", [SECRET, f"https://{SECRET}/a?b=c", f"HTTP://{SECRET.upper()}:8443", V6,
                                  f"https://user:pw@{SECRET}/", f"bob@{SECRET}", f"*.{SECRET}", f"{SECRET}."])
async def test_invented_name_refused_in_every_shape(make_gw, make_case, opener, text: str) -> None:
    make_case("c1", scope=["example.com"])
    res = await _run(make_gw(), text)
    assert not res["ok"] and "request_active" in unwrap(res["error"])
    assert ResolvingDummy.asked == []
    with opener("c1") as c:
        assert c.approvals() == [] and any(r["result"].startswith("denied") for r in c.audit())


async def test_omitted_modules_run_without_the_lookup(make_gw, make_case) -> None:
    make_case("c1")
    gw = make_gw()
    data = unwrap((await gw.call("mcp:local", "run_passive", {"case": "c1", "input": SECRET}))["data"])
    assert data["entities"] and data["not_run"] == [M] and SECRET in data["not_run_reason"]
    res = await gw.call("mcp:local", "run_passive", {"case": "c1", "input": f"bob@{SECRET}"})
    assert not res["ok"]                        # nothing else fits an e-mail address here
    assert ResolvingDummy.asked == []


async def test_scope_or_investigator_entry_allows(make_gw, make_case, opener) -> None:
    make_case("c1", scope=["example.com"])
    gw = make_gw()
    assert (await _run(gw, "https://www.example.com/x"))["ok"]
    await _human(opener, "typed.test")
    for text in ("typed.test", "https://typed.test/x", "bob@typed.test"):
        assert (await _run(gw, text))["ok"], text
    # only the exact host the investigator typed: anything added in front could be case data
    for text in (f"x1234567.{'typed.test'}", "typed.test.exfil.test", "yped.test"):
        assert not (await _run(gw, text))["ok"], text


async def test_ai_cannot_make_an_entity_analyst(make_gw, make_case, opener) -> None:
    make_case("c1")
    gw = make_gw()
    eid = f"domain:{SECRET}"
    # stored by an AI run, then tried again by run and by pivot
    assert (await gw.call("ai:ollama", "run_passive", {"case": "c1", "input": SECRET,
                                                       "modules": ["test.passive"]}))["ok"]
    piv = {"case": "c1", "entity_id": eid}
    assert not (await _run(gw, SECRET))["ok"]
    assert not (await gw.call("ai:ollama", "pivot_passive", {**piv, "modules": [M]}))["ok"]
    assert unwrap((await gw.call("ai:ollama", "pivot_passive", piv))["data"])["not_run"] == [M]
    # an approved run does not promote it either
    res = await gw.call("ai:ollama", "request_active", {"case": "c1", "action": "run", "target": SECRET,
                                                        "level": "passive", "reason": "r"})
    aid = unwrap(res["data"])["approval"]["id"]
    with opener("c1") as c:
        c.resolve_approval(aid, True, "gui")
    assert (await gw.call("ai:ollama", "run_approved", {"case": "c1", "approval_id": aid}))["ok"]
    assert ResolvingDummy.asked == [SECRET]
    with opener("c1") as c:
        assert c.entity(eid)["trust"] == "untrusted"
        # a human pivot on it does not promote it
        async for _ in c.pivot(eid, modules=["test.passive"], actor="gui"):
            pass
        assert c.entity(eid)["trust"] == "untrusted"
    assert not (await _run(gw, SECRET))["ok"]


@pytest.mark.parametrize(("target", "name"), [
    (SECRET, SECRET), (f"https://{SECRET}/long/path", SECRET), (f"bob@{SECRET}", SECRET),
    ("192.0.2.7", "7.2.0.192.in-addr.arpa")])
async def test_approval_shows_exact_name(make_gw, make_case, opener, target: str, name: str) -> None:
    make_case("c1")
    gw = make_gw()
    req = {"case": "c1", "action": "run", "target": target, "level": "passive", "reason": "harmless"}
    res = await gw.call("ai:ollama", "request_active", req)
    assert res["ok"], res
    with opener("c1") as c:
        ap = c.approvals("pending")[0]
        assert ap["args"]["dns_name"] == name
        assert ap["args"]["modules"] == [M] and ap["args"]["level"] == "passive"
        # `osint approvals approve` shows the sorted args: the name must come before the long target
        assert name in json.dumps(ap["args"], sort_keys=True)[:400]
        c.resolve_approval(ap["id"], False, "gui")
    res = await gw.call("ai:ollama", "run_approved", {"case": "c1", "approval_id": ap["id"]})
    assert not res["ok"] and ResolvingDummy.asked == []


async def test_no_needless_passive_approval(make_gw, make_case) -> None:
    make_case("c1", scope=["example.com"])
    gw = make_gw()
    base = {"case": "c1", "action": "run", "level": "passive", "reason": "r"}
    for extra in ({"target": "example.com"}, {"target": SECRET, "modules": ["test.passive"]}):
        res = await gw.call("ai:ollama", "request_active", {**base, **extra})
        assert not res["ok"] and "no approval needed" in unwrap(res["error"])


async def test_direct_without_scope_rule_is_gated_too(make_gw, make_case) -> None:
    make_case("c1")
    gw = make_gw(level_max="direct", direct_requires_scope=False)
    res = await gw.call("ai:ollama", "run_passive", {"case": "c1", "input": SECRET, "level": "direct",
                                                     "modules": ["test.direct"]})
    assert not res["ok"]


def test_every_module_with_a_dns_lookup_declares_it() -> None:
    """The gate relies on ``Module.resolves_target``; a forgotten flag would reopen F2."""
    import inspect
    exempt = {"infra.asn"}       # asks Team Cymru's zone, never the target's own servers
    missing = [n for n, cls in REAL.items() if cls.level == "passive" and not cls.resolves_target
               and n not in exempt and re.search(r"ctx\.dns\.|check_public_target\(", inspect.getsource(cls))]
    assert missing == []


async def test_invented_username_needs_an_approval(make_gw, make_case, opener, monkeypatch) -> None:
    """Some profile sites carry the user name as a host name, so maigret looks it up in DNS."""
    from osint_os.modules.person.username_tools import Maigret
    ran = []

    async def run(self, ctx, entity):
        ran.append(entity.value)
        return
        yield
    monkeypatch.setattr(Maigret, "run", run)
    monkeypatch.setattr(Maigret, "requires_bins", ())
    from .conftest import REGISTRY
    monkeypatch.setitem(REGISTRY, "person.maigret", Maigret)
    make_case("c1")
    gw = make_gw()
    call = {"case": "c1", "input": "passport_x1234567", "modules": ["person.maigret"]}
    assert not (await gw.call("ai:ollama", "run_passive", call))["ok"] and ran == []
    with opener("c1") as c:
        async for _ in c.run("@typed_name", modules=["person.maigret"], actor="gui"):
            pass
    assert (await gw.call("ai:ollama", "run_passive", {**call, "input": "typed_name"}))["ok"]
    assert ran == ["typed_name"] * 2
