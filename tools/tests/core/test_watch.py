"""Watches (0.6.0, E1 and E2): baseline, kinds of change, what is never said, automatic check."""
from __future__ import annotations

import asyncio
import json
import random
import sqlite3
import subprocess
import time
from pathlib import Path

import pytest

from osint_os import cli
from osint_os.core import schema, watch
from osint_os.core.case import Case
from osint_os.core.entities import Entity, LogEvent, Relation
from osint_os.core.module import Module, ModuleError
from osint_os.core.store import Store
from osint_os.modules import REGISTRY
from osint_os.modules.person.email_domain import EmailDomain

DOM = "domain:example.com"
SAYS: dict[str, list] = {}      # module name -> what it yields; an exception is raised


class _Scripted(Module):
    title = description = "t"
    category = "infra"
    input_types = frozenset({"domain"})

    async def run(self, ctx, entity):
        for x in SAYS.get(self.name, []):
            if isinstance(x, asyncio.Event):
                await x.wait()
            elif isinstance(x, Exception):
                raise x
            else:
                yield x() if callable(x) else x


class Src(_Scripted):
    name = "test.src"
    volatile_attrs = ("info.asked_at", "rows.seen", "rank")


class Hist(_Scripted):
    name = "test.hist"
    history = True


class Links(_Scripted):
    name = "test.links"
    volatile_attrs = ("*",)


class Direct(_Scripted):
    name = "test.direct"
    level = "direct"


class Mail(_Scripted):
    name = "test.mail"
    input_types = frozenset({"email"})


class Pool(_Scripted):
    name = "test.pool"
    rotating = frozenset({"ip"})


REG = {m.name: m for m in (Src, Hist, Links, Direct, Mail, Pool)}


def ent(id_: str, **attrs):
    type_, _, value = id_.partition(":")
    return lambda: Entity(type_, value, attrs=dict(attrs))


def rel(src: str, kind: str, dst: str):
    return lambda: Relation(src, dst, kind)


@pytest.fixture
def case(tmp_path: Path, cfg):
    SAYS.clear()
    c = Case.create(tmp_path / "cases", "w", config=cfg, registry=REG)
    c.store.upsert_entity(Entity("domain", "example.com", trust="analyst"))
    yield c
    c.close()


async def collect(gen):
    return [ev async for ev in gen]


def check(case: Case, watch_id: int, **kw) -> dict:
    evs = asyncio.run(collect(case.run_watch(watch_id, actor=kw.pop("actor", "cli"), **kw)))
    assert evs[-1].kind == "finished"
    return evs[-1].data


def said(case: Case, **kw) -> list[tuple]:
    return [(c["kind"], c["subject"], c["attr"], c["old"], c["new"]) for c in reversed(case.changes(**kw))]


def new(case: Case, module: str = "test.src", **kw) -> int:
    return case.add_watch(DOM, modules=[module], actor="cli", **kw)["id"]


# ------------------------------------------------------------------------------ kinds of change
def test_first_run_is_the_baseline_then_the_three_kinds(case) -> None:
    w = new(case)
    SAYS["test.src"] = [ent("ip:1.1.1.1", ports=[80, 22], org="A"), rel(DOM, "resolves_to", "ip:1.1.1.1"),
                        ent("ip:9.9.9.9")]
    d = check(case, w)
    assert (d["changes"], d["baseline"], d["not_checked"]) == (0, ["test.src"], []) and said(case) == []
    SAYS["test.src"] = [ent("ip:1.1.1.1", ports=[22, 80], org="A"), rel(DOM, "resolves_to", "ip:1.1.1.1"),
                        ent("ip:9.9.9.9")]
    assert check(case, w)["changes"] == 0           # the order in a list is no change
    SAYS["test.src"] = [ent("ip:1.1.1.1", ports=[22, 443, 80]), ent("ip:8.8.8.8"),
                        rel(DOM, "resolves_to", "ip:8.8.8.8")]
    assert check(case, w)["changes"] == 5
    assert said(case) == [
        ("added", "ip:8.8.8.8", "", None, None),    # its relation is not said twice
        ("changed", "ip:1.1.1.1", "org", "A", None),
        ("changed", "ip:1.1.1.1", "ports", [22, 80], [22, 80, 443]),
        ("removed", f"{DOM} -resolves_to-> ip:1.1.1.1", "", None, None),
        ("removed", "ip:9.9.9.9", "", None, None)]
    assert case.entity("ip:9.9.9.9") is not None    # nothing is deleted from the case
    assert case.entity("ip:1.1.1.1")["attrs"]["org"] == "A"
    assert check(case, w)["changes"] == 0
    assert case.verify_audit()[0]


def test_compares_what_the_module_gave_not_the_merged_entity(case) -> None:
    case.store.upsert_entity(Entity("ip", "1.1.1.1", attrs={"org": "from elsewhere", "ports": [1]}))
    w = new(case)
    SAYS["test.src"] = [ent("ip:1.1.1.1", ports=[80])]
    check(case, w)
    case.store.upsert_entity(Entity("ip", "1.1.1.1", attrs={"org": "again", "ports": [2]}))
    assert check(case, w)["changes"] == 0
    SAYS["test.src"] = [ent("ip:1.1.1.1", ports=[443])]
    check(case, w)
    assert said(case) == [("changed", "ip:1.1.1.1", "ports", [80], [443])]


def test_the_watched_entity_is_changed_never_added_or_removed(case) -> None:
    w = new(case)
    SAYS["test.src"] = [LogEvent("info", "nothing", "no_result")]
    check(case, w)
    SAYS["test.src"] = [ent(DOM, reg={"status": "ok", "by": {"name": "R"}})]
    check(case, w)
    SAYS["test.src"] = [LogEvent("info", "nothing", "no_result")]
    check(case, w)
    check(case, w)
    assert [x[2:] for x in said(case)] == [("reg.by.name", None, "R"), ("reg.status", None, "ok"),
                                           ("reg.by.name", "R", None), ("reg.status", "ok", None)]
    assert {x[:2] for x in said(case)} == {("changed", DOM)}


def test_volatile_values_and_evidence_are_no_change(case) -> None:
    w = new(case)
    for n in (1, 2):
        SAYS["test.src"] = [ent(DOM, info={"asked_at": n, "evidence": str(n)}, rank=n, evidence=str(n),
                                rows=[{"a": 1, "seen": n}], score=float("nan"))]
        assert check(case, w)["changes"] == 0


# ------------------------------------------------------------------------------ what is never said
@pytest.mark.parametrize("bad", [
    [ModuleError("no answer", code="offline")],
    [ent("ip:1.1.1.1"), ModuleError("too slow", code="timeout")],
    [ent("ip:1.1.1.1"), RuntimeError("crash")],
    [ent("ip:1.1.1.1"), LogEvent("warning", "only some", "partial")],
    [ent("ip:1.1.1.1"), LogEvent("info", "the first 25", "partial")],
    [ent("ip:1.1.1.1"), LogEvent("warning", "stopped at 500")],
    [LogEvent("info", "not sent", "private_not_sent")],
    [ent("ip:1.1.1.1"), rel(DOM, "mentions", "nonsense")],      # a finding that could not be stored
])
def test_incomplete_answers_keep_the_baseline(case, bad) -> None:
    w = new(case)
    full = [ent("ip:1.1.1.1", a=1), ent("ip:9.9.9.9")]
    SAYS["test.src"] = bad
    d = check(case, w)
    assert d["baseline"] == [] and d["not_checked"][0]["module"] == "test.src"
    SAYS["test.src"] = full
    assert check(case, w)["baseline"] == ["test.src"]       # an incomplete first look is no baseline
    SAYS["test.src"] = bad
    d = check(case, w)
    assert d["changes"] == 0 and [x["module"] for x in d["not_checked"]] == ["test.src"]
    assert case.watches()[0]["not_checked"] == d["not_checked"]
    SAYS["test.src"] = full
    assert check(case, w)["changes"] == 0 and case.watches()[0]["not_checked"] == []
    assert said(case) == []


def test_skipped_modules_are_not_checked(case, monkeypatch) -> None:
    w = new(case)
    SAYS["test.src"] = [ent("ip:9.9.9.9")]
    check(case, w)
    monkeypatch.setattr(Src, "requires_secrets", ("some_key",))
    monkeypatch.setattr("osint_os.core.runtime.lookup_secret", lambda name: None)
    d = check(case, w)
    assert d["changes"] == 0 and d["not_checked"][0]["code"] == "needs_key"


def test_history_modules_only_say_what_is_new(case) -> None:
    w = new(case, "test.hist")
    cap = LogEvent("warning", "the 2 newest")
    SAYS["test.hist"] = [ent("ip:1.1.1.1", a=1), ent("ip:2.2.2.2"), cap]
    assert check(case, w)["baseline"] == ["test.hist"]
    SAYS["test.hist"] = [ent("ip:2.2.2.2"), ent("ip:3.3.3.3"), cap]
    d = check(case, w)
    assert d["changes"] == 1 and d["not_checked"][0]["message"] == "the 2 newest"
    SAYS["test.hist"] = [ent("ip:1.1.1.1"), ent("ip:3.3.3.3")]      # complete; back again is not new
    assert check(case, w)["changes"] == 0
    SAYS["test.hist"] = [LogEvent("info", "nothing", "no_result")]
    for codes in (["empty_answer"], []):
        d = check(case, w)
        assert d["changes"] == 0 and [x["code"] for x in d["not_checked"]] == codes
    SAYS["test.hist"] = [ent("ip:1.1.1.1"), ent("ip:2.2.2.2"), ent("ip:3.3.3.3")]
    assert check(case, w)["changes"] == 0
    assert said(case) == [("added", "ip:3.3.3.3", "", None, None)]


def test_the_best_matches_of_a_search_are_compared_although_there_are_more(case) -> None:
    assert REGISTRY["person.wikidata"].history and REGISTRY["infra.gleif"].history
    w, more = new(case, "test.hist"), LogEvent("info", "4 more items match", "more_matches")
    a, b = ent("url:https://www.wikidata.org/wiki/Q1", born="1950"), ent("url:https://www.wikidata.org/wiki/Q2")
    SAYS["test.hist"] = [a, b, more]
    assert check(case, w)["baseline"] == ["test.hist"]
    SAYS["test.hist"] = [ent("url:https://www.wikidata.org/wiki/Q1", born="1950", died="2026"),
                         ent("url:https://www.wikidata.org/wiki/Q3"), more]
    d = check(case, w)
    assert (d["changes"], d["not_checked"]) == (2, []) and {x[0] for x in said(case)} == {"added", "changed"}


# ------------------------------------------------------------------------------ nothing at all
FULL = [ent("ip:1.1.1.1", a=1), rel(DOM, "resolves_to", "ip:1.1.1.1")]
NOTHING = [LogEvent("info", "nothing", "no_result")]
GONE = [("removed", "ip:1.1.1.1", "", None, None)]          # its relation is not said twice


def step(case, w, says, module="test.src") -> tuple[int, list[str]]:
    SAYS[module] = says
    d = check(case, w)
    assert case.watches()[0]["not_checked"] == d["not_checked"]
    return d["changes"], [x["code"] for x in d["not_checked"]]


@pytest.mark.parametrize("empty", [NOTHING, [], [ent(DOM, rank=3)]])       # said so, silent, volatile only
def test_the_first_empty_answer_is_not_believed_the_second_is(case, empty) -> None:
    w = new(case)
    step(case, w, FULL)
    assert step(case, w, empty) == (0, ["empty_answer"]) and said(case) == []
    assert case.store._q("SELECT COUNT(*) FROM watch_items")[0][0] == 2     # the baseline is kept
    assert step(case, w, empty) == (1, []) and said(case) == GONE
    assert step(case, w, empty) == (0, [])                                  # said once
    assert step(case, w, FULL)[0] == 1 and case.changes()[0]["kind"] == "added"


def test_after_one_empty_answer_the_old_baseline_is_compared(case) -> None:
    w = new(case)
    step(case, w, FULL)
    step(case, w, NOTHING)
    assert step(case, w, FULL) == (0, []) and said(case) == []
    step(case, w, NOTHING)
    assert step(case, w, [ent("ip:1.1.1.1", a=2)])[0] == 2      # another value, no relation any more


@pytest.mark.parametrize("between", [FULL,
                                     [ent("ip:1.1.1.1", a=1), LogEvent("warning", "only some", "partial")],
                                     [ent("ip:1.1.1.1", a=1), ModuleError("too slow", code="timeout")]])
def test_something_between_two_empty_answers_starts_again(case, between) -> None:
    w = new(case)
    step(case, w, FULL)
    assert step(case, w, NOTHING) == (0, ["empty_answer"])
    assert step(case, w, between)[0] == 0
    assert step(case, w, NOTHING) == (0, ["empty_answer"]) and said(case) == []
    assert step(case, w, NOTHING) == (1, []) and said(case) == GONE


@pytest.mark.parametrize("between", [[ModuleError("no answer", code="offline")],
                                     [LogEvent("warning", "only some", "partial")]])
def test_a_check_that_failed_does_not_hide_a_removal(case, between) -> None:
    w = new(case)
    step(case, w, FULL)
    assert step(case, w, NOTHING) == (0, ["empty_answer"])
    for _ in range(2):
        assert step(case, w, between)[0] == 0
    assert step(case, w, NOTHING) == (1, []) and said(case) == GONE


def test_the_rule_is_per_module_and_not_for_a_source_that_never_gave_anything(case) -> None:
    w = case.add_watch(DOM, modules=["test.src", "test.hist"], actor="cli")["id"]
    SAYS["test.hist"] = []
    assert step(case, w, [])[1] == step(case, w, [])[1] == []       # nothing before, nothing now
    SAYS["test.hist"] = [ent("ip:5.5.5.5")]
    assert step(case, w, FULL)[0] == 2
    SAYS["test.hist"] = [ent("ip:5.5.5.5"), ent("ip:6.6.6.6")]
    assert step(case, w, []) == (1, ["empty_answer"])               # the other source is compared
    assert case.watches()[0]["not_checked"][0]["module"] == "test.src"


def test_what_an_incomplete_first_look_lacked_is_not_new(case) -> None:
    w = new(case, "test.hist")
    SAYS["test.hist"] = [ent("ip:1.1.1.1"), LogEvent("warning", "some archives failed")]
    check(case, w)
    SAYS["test.hist"] = [ent("ip:1.1.1.1"), ent("ip:2.2.2.2")]
    assert check(case, w)["changes"] == 0
    SAYS["test.hist"].append(ent("ip:3.3.3.3"))
    assert check(case, w)["changes"] == 1


# ------------------------------------------------------------------------------ addresses in turns
def test_an_address_of_a_pool_is_gone_when_it_is_missing_twice(case) -> None:
    w = new(case, "test.pool")
    a, b, c = ([ent(f"ip:1.1.1.{n}", v=1), rel(DOM, "resolves_to", f"ip:1.1.1.{n}")] for n in (1, 2, 3))
    mx = ent("domain:mx.example.com")

    def look(*says) -> tuple[int, list[str]]:
        SAYS["test.pool"] = [x for s in says for x in s]
        d = check(case, w)
        return d["changes"], d["waiting"]
    look(a, b, [mx])
    assert look(a, [mx]) == (0, ["ip:1.1.1.2"]) and said(case) == [] and case.gone() == {}
    assert look(a, b, [mx]) == (0, [])                      # it was only its turn
    assert look(a, [mx]) == (0, ["ip:1.1.1.2"])             # counted from the beginning again
    assert look(a, c) == (3, [])                            # a name does not take turns: gone at once
    assert {x[:2] for x in said(case)} == {("added", "ip:1.1.1.3"), ("removed", "ip:1.1.1.2"),
                                           ("removed", "domain:mx.example.com")}
    look(c)
    assert case.watches()[0]["not_checked"] == []
    assert look() == (0, []) and look() == (2, [])          # twice nothing at all: nothing is waited for


def test_a_large_pool_becomes_quiet_and_says_why(case) -> None:
    """12 addresses, 4 in each answer: this made changes in 29 of 30 checks."""
    draw, w = random.Random(2), new(case, "test.pool")
    pool = [f"9.9.9.{n}" for n in range(12)]
    loud = []
    for _ in range(60):
        SAYS["test.pool"] = [f for ip in draw.sample(pool, 4)
                             for f in (ent(f"ip:{ip}"), rel(DOM, "resolves_to", f"ip:{ip}"))]
        d = check(case, w)
        loud.append(d["changes"])
    assert sum(map(bool, loud[:15])) < 15 and sum(loud[15:]) == 0
    assert [x["code"] for x in d["not_checked"]] == ["changing_pool"]
    assert d["waiting"] == case.watches()[0]["waiting"] == []
    # an address that was never seen is said all the same, and so is the end of everything
    assert step(case, w, [], "test.pool")[0] == 0
    SAYS["test.pool"] = [ent("ip:6.6.6.6")]
    assert check(case, w)["changes"] == 1
    assert step(case, w, [], "test.pool")[0] == 0 and step(case, w, [], "test.pool")[0] == 13
    assert step(case, w, [ent("ip:6.6.6.6")], "test.pool")[0] == 1


def test_an_address_that_comes_back_once_is_no_pool(case) -> None:
    w = new(case, "test.pool")
    for ip, changes in (("1", 0), ("2", 1), ("2", 1), ("1", 1), ("1", 1)):      # there, elsewhere, and back
        assert step(case, w, [ent(f"ip:1.1.1.{ip}")], "test.pool")[0] == changes
    assert [x[:2] for x in said(case)] == [("added", "ip:1.1.1.2"), ("removed", "ip:1.1.1.1"),
                                           ("added", "ip:1.1.1.1"), ("removed", "ip:1.1.1.2")]


def test_a_pool_that_never_shows_an_address_twice_becomes_quiet(case) -> None:
    """Hundreds of addresses, two of them in each answer: every check gave new ones."""
    w, n, loud = new(case, "test.pool"), iter(range(1, 255)), []

    def look(*ips) -> dict:
        SAYS["test.pool"] = [f for ip in ips for f in (ent(f"ip:{ip}"), rel(DOM, "resolves_to", f"ip:{ip}"))]
        return check(case, w)
    for _ in range(20):
        d = look(f"9.9.{next(n)}.1", f"2001:db9:{next(n)}::1")
        loud.append(d["changes"])
    assert all(loud[1:5]) and sum(loud[5:]) == 0
    assert [x["code"] for x in d["not_checked"]] == ["changing_pool"] and d["waiting"] == []
    # another network is said, once
    assert [look("9.9.250.1", "6.6.6.6")["changes"], look("6.6.7.7")["changes"]] == [1, 0]
    assert said(case)[-1][:2] == ("added", "ip:6.6.6.6")


def test_a_domain_that_moves_a_few_times_is_no_pool(case) -> None:
    w = new(case, "test.pool")
    for ip in "11223344555566667777":
        SAYS["test.pool"] = [ent(f"ip:1.1.1.{ip}"), rel(DOM, "resolves_to", f"ip:1.1.1.{ip}")]
        d = check(case, w)
    assert d["not_checked"] == []
    assert [x[1] for x in said(case) if x[0] == "added"] == [f"ip:1.1.1.{ip}" for ip in range(2, 8)]
    assert [x[1] for x in said(case) if x[0] == "removed"] == [f"ip:1.1.1.{ip}" for ip in range(1, 7)]


def test_an_attribute_that_became_volatile_is_not_gone(case, monkeypatch) -> None:
    """The baseline comes from an older version, in which the attribute was still compared."""
    w = new(case)
    step(case, w, [ent(DOM, rank=1, info={"a": 1, "b": 2}), ent("ip:1.1.1.1", old=1)])
    monkeypatch.setattr(Src, "volatile_attrs", (*Src.volatile_attrs, "info.b", "old"))
    assert step(case, w, [ent(DOM, rank=1, info={"a": 1, "b": 3}), ent("ip:1.1.1.1", old=2)]) == (0, [])


def test_the_mail_domain_module_goes_through_the_rule_for_empty_answers(case, monkeypatch) -> None:
    monkeypatch.setattr(EmailDomain, "PAUSE", 0.0)
    records = {("example.com", "MX"): ["10 mx.example.com."], ("example.com", "TXT"): ['"v=spf1 -all"']}
    dns: dict = {}

    async def resolve(self, name, rdtype):
        return dns.get((name, rdtype), [])
    monkeypatch.setattr("osint_os.core.net.PolicyDnsResolver.resolve", resolve)
    case.registry = REGISTRY
    case.store.upsert_entity(Entity("email", "a@example.com"))
    w = case.add_watch("email:a@example.com", modules=["person.email_domain"], actor="cli")["id"]
    dns.update(records)
    assert check(case, w)["baseline"] == ["person.email_domain"]
    dns.clear()
    d = check(case, w)
    assert d["changes"] == 0 and [x["code"] for x in d["not_checked"]] == ["empty_answer"]
    dns.update(records)
    assert check(case, w)["changes"] == 0
    dns.clear()
    check(case, w)
    assert check(case, w)["changes"] > 0
    assert ("removed", "domain:mx.example.com") in {x[:2] for x in said(case)}


# ------------------------------------------------------------------------------ parts that are not known
def part(*about: str) -> LogEvent:
    return LogEvent("warning", "no answer for CAA", "partial", about)


def test_only_what_is_incomplete_is_left_out(case) -> None:
    w = new(case)
    ns1, ns2 = ([ent(f"domain:ns{n}.org"), rel(DOM, "name_server", f"domain:ns{n}.org")] for n in (1, 2))
    a1 = [ent("ip:1.1.1.1"), rel(DOM, "resolves_to", "ip:1.1.1.1")]
    own = {"caa": "x", "txt": ["t"]}
    assert step(case, w, [*ns1, *a1, ent(DOM, dns=own)]) == (0, [])
    # no address and no CAA are known this time; the name server and the TXT record are
    hole = part("resolves_to", "dns.caa")
    assert step(case, w, [*ns2, ent(DOM, dns={"txt": ["u"]}), hole]) == (3, ["partial"])
    assert said(case) == [("added", "domain:ns2.org", "", None, None),
                          ("changed", DOM, "dns.txt", ["t"], ["u"]),
                          ("removed", "domain:ns1.org", "", None, None)]
    # what was kept is compared as soon as it is known again
    assert step(case, w, [*ns2, ent(DOM, dns={"txt": ["u"], "caa": "y"})]) == (2, [])
    assert {x[:3] for x in said(case)[3:]} == {("changed", DOM, "dns.caa"), ("removed", "ip:1.1.1.1", "")}


def test_what_the_first_look_did_not_know_is_not_new(case) -> None:
    w = new(case)
    a = [ent(f"ip:{ip}") for ip in ("1.1.1.1", "9.9.9.9")]
    tie = rel(DOM, "resolves_to", "ip:1.1.1.1")
    assert step(case, w, [a[1], part("resolves_to", "dns.caa")]) == (0, ["partial"])
    assert step(case, w, [a[1], part("dns.caa")]) == (0, ["partial"])
    assert step(case, w, [*a, tie, ent(DOM, dns={"caa": "x"}), part("dns.caa")]) == (1, ["partial"])
    assert step(case, w, [*a, tie, ent(DOM, dns={"caa": "x"})]) == (0, [])
    assert step(case, w, [*a, tie, ent(DOM, dns={"caa": "y"})]) == (1, [])


def test_an_entity_with_two_ties_stays_while_one_of_them_may_be_there(case) -> None:
    w = new(case)
    host, mx, ns = ent("domain:h.org"), rel(DOM, "mail_handled_by", "domain:h.org"), rel(
        DOM, "name_server", "domain:h.org")
    step(case, w, [host, mx, ns, ent("ip:1.1.1.1")])
    assert step(case, w, [ent("ip:1.1.1.1"), part("mail_handled_by")]) == (1, ["partial"])
    assert said(case) == [("removed", f"{DOM} -name_server-> domain:h.org", "", None, None)]


def test_a_cut_list_with_a_name_and_one_without(case, monkeypatch) -> None:
    from osint_os.modules.infra._common import first
    tags, names = ["a", "b"], ("tags",)

    async def run(self, ctx, entity):
        yield Entity("domain", "example.com", attrs={"tags": first(tags, 2, *names), "org": org})
        yield part("caa")               # its own word about something else does not hide the cut
    monkeypatch.setattr(Src, "run", run)
    w, org = new(case), "A"
    check(case, w)
    tags.insert(0, "0")
    org = "B"
    assert check(case, w)["changes"] == 1 and said(case) == [("changed", DOM, "org", "A", "B")]
    names, org = (), "C"
    assert check(case, w)["changes"] == 0


# ---------------------------------------------------------------- the DNS module as it is (second review)
def fake_dns(answers: dict) -> type[Module]:
    class Fake(REGISTRY["infra.dns"]):              # type: ignore[misc]
        async def run(self, ctx, entity):
            class Resolver:
                async def resolve(self, name, rdtype):
                    out = answers.get(rdtype, []) if name == "example.com" else []
                    if isinstance(out, Exception):
                        raise out
                    return out
            ctx.dns = Resolver()
            async for x in super().run(ctx, entity):
                yield x
    return Fake


@pytest.mark.parametrize(("more", "codes"), [
    ({"TXT": [f'"t{n}"' for n in range(55)]}, []),
    ({"CAA": ModuleError("SERVFAIL", code="offline")}, ["partial"]),
    ({"AAAA": ModuleError("no", code="offline"), "SOA": ModuleError("no", code="offline")}, ["partial"])])
def test_dns_sees_a_new_name_server_beside_what_it_does_not_know(case, more, codes) -> None:
    answers = {"A": ["93.184.215.14"], "NS": ["ns1.a.net."], **more}
    case.registry = {**REG, "infra.dns": fake_dns(answers)}
    w = new(case, "infra.dns")
    assert [x["code"] for x in check(case, w)["not_checked"]] == codes
    answers["NS"] = ["ns.evil.net."]
    d = check(case, w)
    assert [x["code"] for x in d["not_checked"]] == codes
    assert [x[:2] for x in said(case)] == [("added", "domain:ns.evil.net"), ("removed", "domain:ns1.a.net")]
    assert check(case, w)["changes"] == 0


def test_dns_a_resolver_that_knows_nothing_once_changes_nothing(case) -> None:
    full = {"A": ["93.184.215.14"], "NS": ["ns1.a.net."], "MX": ["10 mx.a.net."], "TXT": ['"v=spf1 -all"']}
    answers = dict(full)
    case.registry = {**REG, "infra.dns": fake_dns(answers)}
    w = new(case, "infra.dns")
    check(case, w)
    answers.clear()
    d = check(case, w)
    assert (d["changes"], [x["code"] for x in d["not_checked"]]) == (0, ["empty_answer"])
    assert case.gone() == {}
    answers.update(full)
    assert check(case, w)["changes"] == 0
    answers.clear()
    check(case, w)
    assert check(case, w)["changes"] > 3


# ------------------------------------------------------------------------------ what is gone, and what it was
def test_a_name_server_that_another_domain_still_uses_is_not_gone(case) -> None:
    other = Entity("domain", "example.org", trust="analyst")
    ns, tie = ent("domain:ns1.shared.net"), rel(DOM, "name_server", "domain:ns1.shared.net")
    SAYS["test.src"] = [ns, rel(other.id, "name_server", "domain:ns1.shared.net")]
    asyncio.run(collect(case.run(other.value, modules=["test.src"], actor="cli")))
    w = new(case)
    step(case, w, [ns, tie, ent("ip:2.2.2.2")])
    assert step(case, w, [ent("ip:2.2.2.2")])[0] == 1
    ids = {r["src"]: r["id"] for r in case.relations()}
    assert set(case.gone()) == {ids[DOM]}


def test_typing_a_gone_item_in_again_does_not_clear_its_mark(case) -> None:
    w = new(case)
    step(case, w, [ent("domain:ns1.example.net"), ent("ip:2.2.2.2")])
    step(case, w, [ent("ip:2.2.2.2")])
    SAYS["test.src"] = NOTHING
    asyncio.run(collect(case.run("ns1.example.net", modules=["test.src"], actor="cli")))
    assert set(case.gone()) == {"domain:ns1.example.net"}
    SAYS["test.src"] = [ent("domain:ns1.example.net", a=1)]
    asyncio.run(collect(case.run("ns1.example.net", modules=["test.src"], actor="cli")))
    assert case.gone() == {}


def test_gone_until_a_source_shows_it_again(case) -> None:
    w = new(case)
    ns = [ent("domain:ns1.old"), rel(DOM, "name_server", "domain:ns1.old")]
    keep = [ent("ip:1.1.1.1"), rel(DOM, "resolves_to", "ip:1.1.1.1"), ent("ip:2.2.2.2")]
    SAYS["test.src"] = [*ns, *keep]
    check(case, w)
    ids = {r["dst"]: r["id"] for r in case.relations()}
    SAYS["test.src"] = [ent("ip:1.1.1.1"), ent("ip:2.2.2.2")]
    check(case, w)
    change = next(c for c in case.changes() if c["subject"] == "domain:ns1.old")
    want = {"since": change["ts"], "module": "test.src", "watch_id": w}
    assert case.gone() == {"domain:ns1.old": want, ids["domain:ns1.old"]: want, ids["ip:1.1.1.1"]: want}
    assert (change["role"], change["role_detail"]) == ("name_server", "")
    # any source that shows it again takes the mark away, and only that one
    case.store.upsert_entity(Entity("domain", "ns1.old"))
    assert set(case.gone()) == {ids["domain:ns1.old"], ids["ip:1.1.1.1"]}
    SAYS["test.src"] = [*ns, *keep]
    check(case, w)
    assert case.gone() == {}


def test_role_is_the_relation_to_the_watched_entity(case) -> None:
    w = new(case)
    SAYS["test.src"] = [ent(DOM, a=1)]
    check(case, w)
    SAYS["test.src"] = [ent(DOM, a=2), ent("organization:R"), ent("ip:9.9.9.9"), ent("ip:1.1.1.1"),
                        lambda: Relation(DOM, "organization:R", "registered_by", attrs={"role": "registrar"}),
                        rel("organization:R", "links_to", "ip:1.1.1.1")]
    check(case, w)
    assert {c["subject"]: (c["role"], c["role_detail"]) for c in case.changes()} == {
        DOM: ("", ""), "organization:R": ("registered_by", "registrar"), "ip:9.9.9.9": ("", ""),
        "ip:1.1.1.1": ("", "")}


def test_sources_come_from_every_run(case, monkeypatch) -> None:
    off, none = ModuleError("no route", code="offline"), LogEvent("info", "-", "no_result")
    ran = ["test.src", "test.hist", "test.links", "test.direct", "test.pool"]
    SAYS.update({"test.src": [ent("ip:1.1.1.1")], "test.hist": [none], "test.pool": [off],
                 "test.links": [ent(DOM, links={"a": "https://a.example"})],
                 "test.direct": [ent("ip:2.2.2.2")]})
    assert case.watch_sources(DOM) == []
    asyncio.run(collect(case.pivot(DOM, modules=ran, level_max="direct")))
    SAYS["test.src"] = [off]
    asyncio.run(collect(case.pivot(DOM, modules=["test.src"])))         # it did answer once
    rows = case.watch_sources(DOM)
    assert [(r["module"], r["chosen"], r["why"]) for r in rows] == [
        ("test.src", True, ""), ("test.direct", False, "above_level"), ("test.hist", False, "gave_nothing"),
        ("test.links", False, "cannot_change"), ("test.pool", False, "not_connected")]
    assert all(r["resolves_target"] is False for r in rows)
    assert case.add_watch(DOM, actor="cli")["modules"] == ["test.src"]
    with pytest.raises(LookupError):
        case.watch_sources("domain:nope.example")


def test_sources_of_a_case_from_elsewhere(case) -> None:
    cut = [{}, {"level": "info", "code": "partial"}]
    results = [{"outcome": "found"}, {"module": 5, "outcome": "found"},
               {"module": "new.module", "outcome": "found"},
               {"module": "test.src", "outcome": "found", "notes": cut}]
    case.store.start_run("r", "cli", "x", DOM, "passive", [])
    case.store.finish_run("r", "ok", {"results": results})
    assert [(x["module"], x["why"], x["part"]) for x in case.watch_sources(DOM)] == [
        ("test.src", "", True), ("new.module", "not_installed", False)]
    assert case.add_watch(DOM, actor="cli")["modules"] == ["test.src"]


def test_the_interval_of_a_watch_with_an_unknown_module_can_be_changed(case) -> None:
    names = ["new.module", "test.src"]
    with case.store.tx() as c:
        c.execute("INSERT INTO watches(entity_id, modules_json, every, created) VALUES (?, ?, 'manual', 1)",
                  (DOM, json.dumps(names)))
    w = case.add_watch(DOM, modules=names, every="daily", actor="gui")
    assert w["every"] == "daily" and len(case.watches()) == 1
    with pytest.raises(LookupError):
        case.add_watch(DOM, modules=["new.module"], every="daily", actor="gui")


def test_no_source_that_can_change(case) -> None:
    SAYS["test.links"] = [ent(DOM, links={"a": "https://a.example"})]
    with pytest.raises(ValueError, match="run it first"):
        case.add_watch(DOM, actor="cli")
    asyncio.run(collect(case.pivot(DOM, modules=["test.links"])))
    with pytest.raises(ValueError, match="can change later"):
        case.add_watch(DOM, actor="cli")


def test_the_run_says_that_it_was_a_repeated_check(case) -> None:
    w = new(case)
    SAYS["test.src"] = [ent("ip:1.1.1.1")]
    check(case, w)
    SAYS["test.src"] = [ent("ip:2.2.2.2")]
    check(case, w)
    stats = case.store.runs()[-1]["stats"]
    assert (stats["watch_id"], stats["changes"], stats["not_checked"]) == (w, 2, 0)
    runs = [x for x in case.timeline() if x["kind"] == "run"]
    assert [(x["watch_id"], x["changes"]) for x in runs] == [(w, 0), (w, 2)]
    asyncio.run(collect(case.pivot(DOM, modules=["test.src"])))
    assert "watch_id" not in case.timeline()[-1] and "watch_id" not in case.store.runs()[-1]["stats"]


# ------------------------------------------------------------------------------ limits that say so
def test_what_falls_out_of_a_cut_list_is_not_gone(case, monkeypatch) -> None:
    """The source lists one address more; the module keeps five and has no word about it of its own."""
    from osint_os.modules.infra._common import first
    listed = [f"ip:1.1.1.{n}" for n in range(1, 6)]

    async def run(self, ctx, entity):
        for x in first(sorted(listed), 5):
            yield Entity("ip", x[3:])
    monkeypatch.setattr(Src, "run", run)
    w = new(case)
    assert check(case, w)["not_checked"] == []
    listed.append("ip:1.1.1.0")
    d = check(case, w)
    assert said(case) == [] and case.gone() == {}
    assert [(x["module"], x["code"]) for x in d["not_checked"]] == [("test.src", "partial")]
    monkeypatch.setattr("osint_os.core.cuts.note", lambda *a: None)     # what happened before
    check(case, w)
    assert ("removed", "ip:1.1.1.5", "", None, None) in said(case)


def test_new_things_never_push_out_what_is_gone(case, monkeypatch) -> None:
    monkeypatch.setattr(watch, "MAX_CHANGES", 4)
    w = new(case)
    SAYS["test.src"] = [ent("ip:9.9.9.9"), ent(DOM, a=1)]
    check(case, w)
    SAYS["test.src"] = [ent(f"domain:x{n}.org") for n in range(9)] + [ent(DOM, a=2)]
    d = check(case, w)
    assert d["changes"] == 4
    assert sorted(c["kind"] for c in case.changes()) == ["added", "added", "changed", "removed"]
    (row,) = case.watches()[0]["not_checked"]           # it stays with the watch, not only in the log
    assert row["code"] == "too_many_changes" and "7 added" in row["message"]
    assert [a["params"]["left_out"] for a in case.audit() if "left_out" in a["params"]] == [7]


def test_changes_and_baselines_of_a_watch_are_limited(case, monkeypatch) -> None:
    monkeypatch.setattr(watch, "MAX_KEPT", 5)
    monkeypatch.setattr(watch, "MAX_ITEMS", 6)
    w = new(case)
    for n in range(6):
        SAYS["test.src"] = [ent(f"ip:1.1.1.{n}")]
        d = check(case, w)
    kinds = [c["kind"] for c in case.changes(watch_id=w)]
    assert len(kinds) == 5 and kinds.count("removed") == 5      # they carry the marks
    assert [x["code"] for x in d["not_checked"]] == ["too_many_changes"]
    h = new(case, "test.hist")
    count = lambda: case.store._q("SELECT COUNT(*) FROM watch_items WHERE watch_id = ?", (h,))[0][0]  # noqa: E731
    for n in range(3):
        SAYS["test.hist"] = [ent(f"ip:2.2.{n}.{i}") for i in range(3)]
        d = check(case, h)
        assert count() <= 6
    assert any(x["code"] == "too_many_items" and "3 of the oldest" in x["message"] for x in d["not_checked"])
    SAYS["test.hist"] = [ent(f"ip:3.3.3.{i}") for i in range(9)]
    d = check(case, h)
    assert d["changes"] == 0 and d["not_checked"][0]["code"] == "too_many_items" and count() == 6


def test_a_stopped_check_changes_nothing(case) -> None:
    w = new(case)
    SAYS["test.src"] = [ent("ip:9.9.9.9")]
    check(case, w)
    before = case.watches()

    async def stop() -> None:
        SAYS["test.src"] = [ent("ip:1.1.1.1"), asyncio.Event()]
        gen = case.run_watch(w, actor="cli")
        async for ev in gen:
            if ev.kind == "entity":
                break
        await gen.aclose()
    asyncio.run(stop())
    assert case.watches() == before and said(case) == []
    assert case.store.runs()[-1]["status"] == "cancelled"


def test_two_checks_at_once(case, cfg) -> None:
    """Neither says a change twice, and the older answer never undoes the newer one."""
    w = new(case)
    SAYS["test.src"] = [ent("ip:1.1.1.1")]
    check(case, w)

    async def both() -> tuple:
        gate = asyncio.Event()
        with Case.open(case.path.parent, "w", config=cfg, registry=REG) as other:
            SAYS["test.src"] = [ent("ip:1.1.1.1"), gate]            # asked first, ends last
            slow = asyncio.create_task(collect(other.run_watch(w, actor="cli")))
            while not other.store._q("SELECT 1 FROM audit WHERE action = 'module.start' AND seq > 5"):
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.05)
            SAYS["test.src"] = [ent("ip:1.1.1.1"), ent("ip:2.2.2.2")]
            fast = await collect(case.run_watch(w, actor="cli"))
            gate.set()
            return fast[-1].data, (await slow)[-1].data
    fast, slow = asyncio.run(both())
    assert fast["changes"] == 1
    assert slow["changes"] == 0 and slow["not_checked"][0]["code"] == "overtaken"
    assert check(case, w)["changes"] == 0
    assert said(case) == [("added", "ip:2.2.2.2", "", None, None)] and case.verify_audit()[0]


# ------------------------------------------------------------------------------ sizes, hostile content
def test_values_and_number_of_changes_are_capped(case, monkeypatch) -> None:
    w = new(case)
    big = [f"CVE-2020-{n}" for n in range(500)]
    SAYS["test.src"] = [ent(DOM, cves=big, text="x" * 5000 + "old", huge="y" * 50_000, flat="s")]
    check(case, w)
    SAYS["test.src"] = [ent(DOM, cves=[*big, "CVE-2026-1"], text="x" * 5000 + "new", huge="z" * 50_000,
                            flat="\x1b[31m<script>한" * 200)]
    check(case, w)
    got = {c["attr"]: c for c in case.changes()}
    assert got["cves"]["old"] == [] and got["cves"]["new"] == ["CVE-2026-1"]
    assert got["text"]["new"].endswith("xnew") and len(got["text"]["new"]) < 60
    assert len(got["huge"]["new"]) <= watch.SHOWN + 5 and len(got["flat"]["new"]) <= watch.SHOWN + 5
    monkeypatch.setattr(watch, "MAX_CHANGES", 3)
    SAYS["test.src"] += [ent(f"ip:1.1.1.{n}") for n in range(10)]
    evs = asyncio.run(collect(case.run_watch(w, actor="cli")))
    assert evs[-1].data["changes"] == 3 and "7 more changes" in evs[-2].data["message"]


def test_a_long_text_is_not_cut_in_a_word(case) -> None:
    """D1 of 0.9.0: "…5678 …" says more than nothing about a number that a masked report has to hide."""
    from osint_os.core.watch import _shown
    secrets = ("010-1234-5678", "gildong.hong@example.com")
    for secret in secrets:
        for cut in range(1, len(secret)):
            text = "x " * 600 + secret + " " + "y" * (39 - len(secret) + cut)
            old, new = _shown(text + "A", text + "B")
            assert old[0] == "…" and secret in old and secret in new
    old, _ = _shown("z" * 2000 + "A", "z" * 2000 + "B")         # no word begins near
    assert old == "…" + "z" * 40 + "A"
    case.store.upsert_entity(Entity("phone", "+821012345678"))
    with case.store.tx() as c:          # as an older version has stored it
        c.execute("INSERT INTO changes(watch_id,entity_id,run_id,ts,module,kind,subject,attr,old_json,"
                  "new_json) VALUES (1,?,'r',1,'m','changed',?,'a',?,?)",
                  (DOM, DOM, '"…34-5678 call me"', '"…34-5678 call her"'))
    for fmt in ("html", "md", "json"):
        text = case.report(fmt, options={"mask": ["phones"]}).read_text()
        assert "5678" not in text and "call her" in text


def test_many_attributes_are_compared_in_blocks() -> None:
    a = watch.flatten({"m": {str(n): n for n in range(2000)}, "k": 1})
    assert a.keys() == {"m", "k"}


# ------------------------------------------------------------------------------ add, rm, list
def test_add_refuses(case) -> None:
    for exc, kw in (
            (LookupError, {"modules": ["nope"]}), (PermissionError, {"modules": ["test.direct"]}),
            (ValueError, {"modules": ["test.mail"]}), (ValueError, {"modules": ["test.src"], "every": "x"}),
            (ValueError, {}), (PermissionError, {"modules": ["test.src"], "actor": "mcp:x"})):
        with pytest.raises(exc):
            case.add_watch(DOM, **{"actor": "cli", **kw})
    with pytest.raises(LookupError):
        case.add_watch("domain:other.example", modules=["test.src"], actor="cli")
    case.store.upsert_entity(Entity("file", "a.pdf"))
    with pytest.raises(ValueError, match="file"):
        case.add_watch("file:a.pdf", modules=["test.src"], actor="cli")
    w = new(case)
    for who in ("mcp:x", "ai:claude"):
        with pytest.raises(PermissionError):
            case.remove_watch(w, actor=who)
        with pytest.raises(PermissionError):
            check(case, w, actor=who)
    assert len(case.watches()) == 1


def test_a_module_that_became_direct_is_refused_when_run(case, monkeypatch) -> None:
    w = new(case)
    SAYS["test.src"] = [ent("ip:1.1.1.1")]
    check(case, w)
    monkeypatch.setattr(Src, "level", "direct")
    d = check(case, w)
    assert d["entities"] == 0 and d["not_checked"][0]["code"] == "blocked"


def test_default_modules_and_adding_twice(case) -> None:
    SAYS.update({"test.src": [ent("ip:1.1.1.1")], "test.links": [ent(DOM, links={"a": "https://a.example"})],
                 "test.direct": [ent("ip:2.2.2.2")], "test.hist": [LogEvent("info", "-", "no_result")]})
    asyncio.run(collect(case.pivot(DOM, level_max="direct")))
    w = case.add_watch(DOM, actor="gui")
    assert w["modules"] == ["test.src"] and w["every"] == "manual" and w["last_run"] is None
    again = case.add_watch(DOM, every="daily", actor="gui")
    assert again["id"] == w["id"] and again["every"] == "daily" and len(case.watches()) == 1


def test_removed_watch_keeps_its_changes_and_its_number(case) -> None:
    w = new(case)
    SAYS["test.src"] = [ent("ip:1.1.1.1")]
    check(case, w)
    SAYS["test.src"] = [ent("ip:2.2.2.2")]
    check(case, w, run_id="r2")
    assert case.watches()[0]["unseen"] == 2 and case.watches()[0]["last_run_id"] == "r2"
    case.mark_changes_seen(case.changes()[0]["id"])
    assert case.watches()[0]["unseen"] == 0
    assert case.remove_watch(w, actor="cli") and not case.remove_watch(w, actor="cli")
    assert case.watches() == [] and len(case.changes(watch_id=w)) == 2
    assert case.store._q("SELECT COUNT(*) FROM watch_items")[0][0] == 0
    assert new(case) > w
    with pytest.raises(LookupError):
        check(case, w)


def test_changes_filters(case) -> None:
    w = new(case)
    SAYS["test.src"] = [ent("ip:1.1.1.1")]
    check(case, w)
    SAYS["test.src"] = [ent("ip:2.2.2.2")]
    check(case, w)
    rows = case.changes()
    assert [r["id"] for r in rows] == sorted((r["id"] for r in rows), reverse=True)
    assert case.changes(since=time.time() + 1) == [] == case.changes(watch_id=w + 1)
    assert len(case.changes(limit=1)) == 1


# ------------------------------------------------------------------------------ schema v2
def test_a_case_of_0_5_0_is_migrated_whole(tmp_path: Path, cfg, monkeypatch) -> None:
    SAYS.clear()
    SAYS["test.src"] = [ent("ip:1.1.1.1", a=1), rel(DOM, "resolves_to", "ip:1.1.1.1")]
    root = tmp_path / "cases"
    with monkeypatch.context() as m:
        m.setattr(schema, "MIGRATIONS", schema.MIGRATIONS[:1])
        with Case.create(root, "old", config=cfg, registry=REG) as c:
            asyncio.run(collect(c.run("example.com", modules=["test.src"])))
            c.add_note(DOM, "a note", "cli")
            c.create_approval(actor="mcp:x", tool="t", args={})
    tables = ("entities", "relations", "evidence", "runs", "notes", "approvals", "settings", "audit")

    def dump() -> dict:
        with sqlite3.connect(root / "old" / "case.db") as db:
            return {t: db.execute(f"SELECT * FROM {t} ORDER BY rowid").fetchall() for t in tables}
    before = dump()
    assert len(before["audit"]) > 4
    for _ in range(2):
        with Case.open(root, "old", config=cfg, registry=REG) as c:
            assert schema.schema_version(c.store._conn) == 2
            assert c.verify_audit()[0] and c.store._q("PRAGMA foreign_key_check") == []
    assert dump() == before
    with Case.open(root, "old", config=cfg, registry=REG) as c:
        assert c.add_watch(DOM, actor="cli")["modules"] == ["test.src"]     # from its old run


def test_failed_migration_leaves_the_old_schema(tmp_path: Path, monkeypatch) -> None:
    with monkeypatch.context() as m:
        m.setattr(schema, "MIGRATIONS", schema.MIGRATIONS[:1])
        Store(tmp_path / "a.db").close()
    with monkeypatch.context() as m:
        m.setattr(schema, "MIGRATIONS", [schema.MIGRATIONS[0], schema.MIGRATIONS[1] + "\nNOT SQL;"])
        with pytest.raises(sqlite3.OperationalError):
            Store(tmp_path / "a.db", must_exist=True)
    s = Store(tmp_path / "a.db", must_exist=True)
    assert schema.schema_version(s._conn) == 2
    s.close()


def test_module_declarations() -> None:
    for name, cls in REGISTRY.items():
        assert isinstance(cls.volatile_attrs, tuple) and isinstance(cls.history, bool), name
        assert all(isinstance(p, str) and p for p in cls.volatile_attrs), name
    rdap = REGISTRY["infra.rdap"].volatile_attrs
    a, b = ({"rdap": {"events": {"registration": "x", "last update of RDAP database": t}}} for t in "ab")
    assert watch.flatten(a, rdap) == watch.flatten(b, rdap) == {"rdap.events.registration": "x"}


# ------------------------------------------------------------------------------ automatic check
def test_due() -> None:
    now = 1e9
    w = {"every": "daily", "last_run": None}
    assert watch.due(w, now) and not watch.due({**w, "every": "manual"}, now)
    assert not watch.due({**w, "last_run": now - 3600}, now)
    assert watch.due({**w, "last_run": now - 86000}, now)
    assert not watch.due({"every": "weekly", "last_run": now - 5 * 86400}, now)
    assert watch.due({**w, "last_run": now + 1e6}, now)         # the clock was set back


@pytest.fixture
def cases(tmp_path: Path, monkeypatch):
    """Three cases, the middle one damaged; the CLI sees the scripted modules."""
    SAYS.clear()
    SAYS["test.src"] = [ent("ip:1.1.1.1")]
    monkeypatch.setattr("osint_os.core.runtime.default_registry", lambda: REG)
    monkeypatch.setattr("osint_os.config._env_proxy", lambda: "")
    root = tmp_path / "cases"
    for name in ("a", "c"):
        with Case.create(root, name) as c:
            c.store.upsert_entity(Entity("domain", "example.com"))
            c.add_watch(DOM, modules=["test.src"], every="daily", actor="cli")
            c.add_watch(DOM, modules=["test.hist"], actor="cli")        # manual
    (root / "b").mkdir()
    (root / "b" / "case.db").write_bytes(b"garbage" * 1000)
    return root


def osint(capsys, *argv: str) -> tuple[int, str, str]:
    rc = cli.main(list(argv))
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


def test_run_due_goes_on_after_a_damaged_case(cases, capsys, monkeypatch) -> None:
    told: list[int] = []
    monkeypatch.setattr(watch, "notify", told.append)
    rc, out, err = osint(capsys, "watch", "run", "--due", "--all-cases")
    assert rc == 4 and out.count("checked: 0 change(s)") == 2 and "case b" in err and "example.com" not in out
    rc, out, err = osint(capsys, "watch", "run", "--due", "--case", "a")        # not due again
    assert (rc, out) == (0, "") and "nothing is due" in err
    for name in ("a", "c"):
        with Case.open(cases, name) as c:
            c.store._conn.execute("UPDATE watches SET last_run = last_run - 90000")
            assert c.store.runs()[0]["actor"] == "system" and len(c.store.runs()) == 1
    SAYS["test.src"] = [ent("ip:2.2.2.2")]
    osint(capsys, "watch", "run", "--due", "--all-cases")
    assert told == [0, 0, 4]


def test_only_one_automatic_check(cases, capsys) -> None:
    with watch.only_one(cases) as free:
        assert free
        rc, out, err = osint(capsys, "watch", "run", "--due", "--all-cases")
        assert rc == 0 and out == "" and "another automatic check" in err
    assert osint(capsys, "watch", "run", "--due", "--all-cases")[0] == 4


def test_notification_has_only_the_number(monkeypatch) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(watch.shutil, "which", lambda *a, **k: "/usr/bin/notify-send")
    monkeypatch.setattr(watch.subprocess, "run", lambda argv, **k: seen.append(argv))
    monkeypatch.setenv("LANG", "en_US.UTF-8")
    watch.notify(0)
    watch.notify(3)
    monkeypatch.setenv("LANG", "ko_KR.UTF-8")
    watch.notify(1)
    assert [a[-1] for a in seen] == ["3 changes in what you watch", "지켜보는 대상에서 변경 1건"]


@pytest.fixture
def timer(tmp_path: Path, monkeypatch):
    """A helper script in place of the real one: says ``state``, writes down how it was called."""
    helper = tmp_path / "watch-timer"
    monkeypatch.setattr(watch, "TIMER", str(helper))

    def make(state: str, code: int = 0, message: str = "") -> Path:
        log = tmp_path / "calls"
        log.unlink(missing_ok=True)
        helper.write_text(f"""#!/bin/sh
echo "$#:$1" >>'{log}'
[ "$1" = status ] && {{ echo '{state}'; exit 0; }}
echo '{message}' >&2; exit {code}
""")
        helper.chmod(0o700)
        return log
    return make


@pytest.mark.parametrize("state, enabled, available", [
    ("on", True, True), ("off", False, True), ("unavailable", False, False), ("", False, False),
    ("enabled", False, False)])
def test_auto(state, enabled, available, timer, capsys) -> None:
    log = timer(state)
    assert watch.auto_status() == {"enabled": enabled, "available": available}
    for arg in ("on", "off"):
        log.unlink()
        rc, _, err = osint(capsys, "watch", "auto", arg)
        assert rc == (0 if available else 2)
        assert ("tell the sources what is being watched" in err) is (available and arg == "on")
        sets = [x for x in log.read_text().split() if x != "1:status"]
        assert sets == ([f"1:{arg}"] if available else [])
    if not available:
        with pytest.raises(RuntimeError, match="not available"):
            watch.auto_set(False)


def test_auto_that_fails(timer, monkeypatch) -> None:
    timer("off", 1, "no user manager")
    with pytest.raises(RuntimeError, match="no user manager"):
        watch.auto_set(True)
    monkeypatch.setattr(watch, "TIMER", "/nonexistent/watch-timer")
    assert watch.auto_status() == {"enabled": False, "available": False}

    def slow(*a, **k):
        raise subprocess.TimeoutExpired("watch-timer", 30)
    monkeypatch.setattr(watch.subprocess, "run", slow)
    assert watch.auto_status() == {"enabled": False, "available": False}


def test_the_helper_of_the_image_is_the_one_that_is_called() -> None:
    image = Path(__file__).resolve().parents[3] / "os/overlay/includes.chroot"
    text = (image / watch.TIMER.lstrip("/")).read_text()
    assert watch.UNIT in text and all(f"\t{a})" in text for a in ("on", "off", "status"))
    assert "systemctl" not in Path(watch.__file__).read_text()


# ------------------------------------------------------------------------------ CLI
def test_cli_life_of_a_watch(cases, capsys) -> None:
    cli.main(["case", "use", "a"])
    capsys.readouterr()
    assert osint(capsys, "watch", "add", DOM)[0] == 1           # nothing was run yet
    assert osint(capsys, "watch", "add", DOM, "-m", "test.direct")[0] == 3
    assert osint(capsys, "watch", "add", "domain:nope.example", "-m", "test.src")[0] == 2
    rc, out, _ = osint(capsys, "watch", "add", DOM, "-m", "test.src", "--every", "weekly", "--json")
    w = str(json.loads(out)["id"])
    assert rc == 0 and json.loads(out)["every"] == "weekly"
    assert "no watch 9 (see `osint watch list`)" in osint(capsys, "watch", "changes", "9")[2]
    assert osint(capsys, "watch", "changes", "9")[0] == 2 == osint(capsys, "watch", "run", "9")[0]
    assert "not checked yet: run `osint watch run` first" in osint(capsys, "watch", "changes")[2]
    rc, out, _ = osint(capsys, "watch", "run", w)
    assert rc == 0 and "first look" in out and "changes:" not in out
    assert osint(capsys, "watch", "changes")[2] == "osint: no changes\n"
    assert "changes: none" in osint(capsys, "watch", "run", w)[1]
    SAYS["test.src"] = [ent("keyword:evil\x1b[31m text"), ent(DOM, note="line\nbreak \x1b]0;x\x07")]
    out = osint(capsys, "watch", "run", w)[1]
    lines = out.splitlines()                                    # nothing that was known already
    assert "\x1b" not in out and lines[1] == "changes: 3" and lines[0].startswith(f"watch {w}:")
    assert [x.split()[2] for x in lines[2:]] == ["removed", "changed", "added"]
    assert "3 new change(s)" in osint(capsys, "watch", "list")[1]
    rc, out, _ = osint(capsys, "watch", "changes", w, "--since", "1d")
    assert rc == 0 and len(out.splitlines()) == 3 and "\x1b" not in out and "removed  ip:1.1.1.1" in out
    assert "0 new change(s)" in osint(capsys, "watch", "list")[1]
    assert json.loads(osint(capsys, "watch", "changes", "--json")[1].splitlines()[0])["watch_id"] == int(w)
    SAYS["test.src"] = [ModuleError("no route", code="offline")]
    rc, out, _ = osint(capsys, "watch", "run", w)
    assert rc == 4 and "NOT CHECKED: test.src: no route" in out and "changes:" not in out
    assert osint(capsys, "watch", "changes", "--since", "yesterday")[0] == 1
    assert osint(capsys, "watch", "rm", w)[0] == 0 and osint(capsys, "watch", "rm", w)[0] == 2
    assert osint(capsys, "watch", "rm", "x")[0] == 1 and osint(capsys, "watch", "run", "--all-cases")[0] == 1
    assert osint(capsys, "watch", "auto", "maybe")[0] == 1


def test_cli_run_verbose_and_long_lists(cases, capsys, monkeypatch) -> None:
    monkeypatch.setattr(cli, "MAX_SHOWN", 2)
    cli.main(["case", "use", "a"])
    capsys.readouterr()
    w = json.loads(osint(capsys, "watch", "add", DOM, "-m", "test.src", "--json")[1])["id"]
    assert "module(s)" in osint(capsys, "watch", "run", str(w), "-v")[1]
    SAYS["test.src"] = [ent(f"ip:3.3.3.{n}") for n in range(5)]
    out = osint(capsys, "watch", "run", str(w))[1]
    assert "changes: 6" in out and f"and 4 more: osint watch changes {w}" in out and "  + ip" not in out


def test_cli_marks_what_is_gone(cases, capsys) -> None:
    cli.main(["case", "use", "a"])
    capsys.readouterr()
    SAYS["test.src"] = [ent("organization:Old"), lambda: Relation(
        DOM, "organization:Old", "registered_by", attrs={"role": "registrar"})]
    w = json.loads(osint(capsys, "watch", "add", DOM, "-m", "test.src", "--json")[1])["id"]
    osint(capsys, "watch", "run", str(w))
    SAYS["test.src"] = [ent("ip:1.1.1.1")]
    assert "removed  organization:Old (registered_by, registrar)" in osint(capsys, "watch", "run", str(w))[1]
    out = osint(capsys, "show", "organization:Old")[1]
    assert out.count("no longer shown by test.src since the check of") == 2
    assert f"{DOM} -registered_by (registrar)-> organization:Old" in out
    got = json.loads(osint(capsys, "show", DOM, "--json")[1])
    assert got["gone"] is None and [bool(r["gone"]) for r in got["relations"]] == [True]
    assert osint(capsys, "entities")[1].count("no longer shown") == 1


@pytest.mark.parametrize("argv", [("watch", "add"), ("show",), ("pivot",), ("note",)])
def test_cli_names_the_id_that_was_meant(cases, capsys, argv) -> None:
    cli.main(["case", "use", "a"])
    more = ("text",) if argv == ("note",) else ()
    rc, _, err = osint(capsys, *argv, "example.com", *more)
    assert rc == 2 and "did you mean domain:example.com?" in err
    rc, _, err = osint(capsys, *argv, "other.org", *more)
    assert rc == 2 and "did you mean" not in err and "osint entities" in err


def test_auto_says_what_it_covers(cases, timer, capsys) -> None:
    timer("on")
    _, out, err = osint(capsys, "watch", "auto", "on")
    assert "2 watch(es) in 2 case(s)" in out
    for fact in ("ALL cases", "network mode that is active at that moment", "your IP address", "3 am"):
        assert fact in err


@pytest.mark.parametrize("jump", [-86400.0, 0.0, 86400.0])
def test_what_is_gone_follows_the_order_of_the_checks_not_the_clock(case, monkeypatch, jump: float) -> None:
    """The clock is set (back or forward) between two checks, as a virtual machine does after its start."""
    real, off = time.time, [0.0]
    monkeypatch.setattr(time, "time", lambda: real() + off[0])
    a = [ent("domain:a.net"), rel(DOM, "links_to", "domain:a.net")]
    b = [ent("domain:b.net"), rel(DOM, "links_to", "domain:b.net")]
    link = Relation(DOM, "domain:b.net", "links_to").id
    w = new(case)
    SAYS["test.src"] = a + b
    check(case, w)
    off[0] += jump
    SAYS["test.src"] = a
    assert check(case, w)["changes"] == 1
    assert set(case.gone()) == {"domain:b.net", link}
    off[0] += jump
    SAYS["test.src"] = a + b
    assert check(case, w)["changes"] == 1
    assert case.gone() == {}
