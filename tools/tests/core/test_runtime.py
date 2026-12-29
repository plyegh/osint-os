from __future__ import annotations

from pathlib import Path

import pytest

from osint_os.core.case import Case
from osint_os.core.entities import Entity, LogEvent
from osint_os.core.module import Module
from osint_os.core.runtime import internal_name
from osint_os.modules import REGISTRY

from . import dummies


@pytest.fixture
def case(tmp_path: Path, cfg) -> Case:
    c = Case.create(tmp_path / "cases", "rt", scope=["example.com"], config=cfg,
                    registry=dummies.REGISTRY)
    yield c
    c.close()


async def collect(gen):
    return [ev async for ev in gen]


def by_kind(events, kind):
    return [e for e in events if e.kind == kind]


async def test_run_isolates_failures(case: Case, monkeypatch) -> None:
    monkeypatch.setattr("osint_os.core.runtime.lookup_secret", lambda n: None)
    case.registry = {k: v for k, v in dummies.REGISTRY.items() if k != "test.secret"}
    events = await collect(case.run("Example.com"))
    assert events[0].kind == "started" and events[-1].kind == "finished"
    run_id = events[0].run_id
    assert all(e.run_id == run_id for e in events)
    errors = {e.module: e.data["message"] for e in by_kind(events, "module_error")}
    assert "boom" in errors["test.crash"]
    assert "timed out" in errors["test.slow"]
    assert errors["test.expected"] == "API said no"
    assert "network policy" in errors["test.egress"] and "evil.example.net" in errors["test.egress"]
    codes = {e.module: e.data["code"] for e in by_kind(events, "module_error")}
    assert codes == {"test.crash": "error", "test.slow": "timeout", "test.expected": "error",
                     "test.egress": "blocked"}
    logged = {a["params"]["code"] for a in case.audit(limit=1000) if a["action"] == "module.error"}
    assert logged == set(codes.values())
    assert {e.module for e in by_kind(events, "module_finished")} == {"test.good"}
    # level gating: direct/active skipped at passive; email-only module not selected
    skipped = [e.data["message"] for e in by_kind(events, "log") if "skipped" in e.data.get("message", "")]
    assert len(skipped) == 2
    assert "test.emailonly" not in events[0].data["modules"]
    assert events[-1].data["status"] == "partial" and events[-1].data["errors"] == 4
    # merged into the store while streaming
    ip = case.entity("ip:93.184.215.14")
    assert ip and ip["sources"] == ["test.good"] and ip["trust"] == "untrusted"
    assert case.entity("keyword:before crash") is not None          # partial output kept
    assert case.entity("domain:example.com")["trust"] == "analyst"
    assert case.entity("domain:sub.example.net") is not None        # relation stub endpoint
    assert len(case.relations()) == 2
    assert len(case.evidence()) == 1 and len(by_kind(events, "evidence")) == 1
    # audit trail
    actions = [a["action"] for a in case.audit(limit=1000)]
    assert actions.count("run.start") == 1 and actions.count("run.finish") == 1
    assert actions.count("module.start") == 5 and actions.count("module.error") == 4
    assert actions.count("module.finish") == 1
    ok, _ = case.verify_audit()
    assert ok
    runs = case.store.runs()
    assert runs[0]["status"] == "partial" and runs[0]["id"] == run_id
    kinds = {t["kind"] for t in case.timeline()}
    assert {"run", "module.start", "module.error", "evidence"} <= kinds


async def test_direct_level(case: Case) -> None:
    events = await collect(case.run("example.com", modules=["test.direct"], level_max="direct"))
    assert by_kind(events, "module_finished") and case.entity("keyword:direct ran")


async def test_active_requires_scope_and_in_scope(tmp_path: Path, cfg, case: Case) -> None:
    with pytest.raises(PermissionError, match="outside"):
        await collect(case.run("other.org", modules=["test.active"], level_max="active"))
    events = await collect(case.run("www.example.com", modules=["test.active"], level_max="active"))
    assert case.entity("keyword:active ran in_scope=True") is not None
    assert events[-1].data["status"] == "ok"
    with Case.create(tmp_path / "cases", "noscope", config=cfg, registry=dummies.REGISTRY) as c2:
        with pytest.raises(PermissionError, match="scope"):
            await collect(c2.run("example.com", modules=["test.active"], level_max="active"))


async def test_unknown_module_and_level(case: Case) -> None:
    with pytest.raises(LookupError):
        await collect(case.run("example.com", modules=["nope"]))
    with pytest.raises(ValueError):
        await collect(case.run("example.com", level_max="ultra"))


async def test_missing_secret_skips_module(case: Case, monkeypatch) -> None:
    monkeypatch.setattr("osint_os.core.runtime.lookup_secret", lambda n: None)
    case.registry = {"test.secret": dummies.SecretModule}
    events = await collect(case.run("example.com"))
    assert not by_kind(events, "module_error")
    skip = [e for e in by_kind(events, "log") if e.data.get("skipped")]
    assert len(skip) == 1 and skip[0].module == "test.secret"
    assert "no API key: demo_key" in skip[0].data["reason"] and "osint keys set" in skip[0].data["reason"]
    assert skip[0].data["code"] == "needs_key"
    assert events[-1].data["status"] == "nothing_to_run" and events[-1].data["skipped"] == 1
    assert "module.skip" in [a["action"] for a in case.audit(limit=100)]


async def test_missing_binary_skips_module_not_error(case: Case) -> None:
    case.registry = {"test.nobin": dummies.NeedsBinModule, "test.good": dummies.GoodModule}
    events = await collect(case.run("example.com"))
    assert not [e for e in by_kind(events, "module_error") if e.module == "test.nobin"]
    skip = [e for e in by_kind(events, "log") if e.data.get("skipped")]
    assert [e.module for e in skip] == ["test.nobin"]
    assert skip[0].data["reason"] == "not installed: missing binary osint-os-no-such-tool-xyz"
    assert "skipped test.nobin: not installed" in skip[0].data["message"]
    fin = events[-1].data
    assert fin["status"] == "ok" and fin["skipped"] == 1 and fin["errors"] == 0
    audit = [a for a in case.audit(limit=100) if a["action"] == "module.skip"]
    assert audit and audit[0]["result"] == "skipped" and audit[0]["params"]["module"] == "test.nobin"
    assert case.verify_audit()[0]


def test_list_modules_reports_unavailable(monkeypatch) -> None:
    from osint_os import api
    monkeypatch.setattr("osint_os.api.default_registry",
                        lambda: {"test.nobin": dummies.NeedsBinModule, "test.good": dummies.GoodModule})
    mods = {m["name"]: m for m in api.list_modules()}
    assert mods["test.good"]["available"] and mods["test.good"]["reason"] == ""
    nb = mods["test.nobin"]
    assert not nb["available"] and nb["missing"] == ["osint-os-no-such-tool-xyz"]
    assert nb["reason"] == "not installed: missing binary osint-os-no-such-tool-xyz"


async def test_undeclared_source_key_readable_llm_key_not(case: Case, monkeypatch) -> None:
    seen = []
    monkeypatch.setattr("osint_os.core.runtime.lookup_secret", lambda n: seen.append(n) or "v")
    case.registry = {"test.optkey": dummies.OptionalKeyModule}
    events = await collect(case.run("example.com"))
    assert by_kind(events, "module_finished"), [e.to_dict() for e in events]
    assert case.entity("keyword:github_token=yes") is not None
    assert case.entity("keyword:llm=denied") is not None
    assert "llm.anthropic" not in seen


async def test_secret_provided(case: Case, monkeypatch) -> None:
    monkeypatch.setattr("osint_os.core.runtime.lookup_secret", lambda n: "k" if n == "demo_key" else None)
    case.registry = {"test.secret": dummies.SecretModule}
    await collect(case.run("example.com"))
    assert case.entity("keyword:has key") is not None


async def test_pivot(case: Case) -> None:
    await collect(case.run("example.com", modules=["test.good"]))
    case.registry = dict(dummies.REGISTRY)
    events = await collect(case.pivot("domain:sub.example.net", modules=["test.good"]))
    assert events[0].data["entity"]["id"] == "domain:sub.example.net"
    assert events[-1].data["status"] == "ok"
    with pytest.raises(LookupError):
        await collect(case.pivot("domain:none.example"))


async def test_run_id_passthrough_and_ai_actor_untrusted(case: Case) -> None:
    events = await collect(case.run("seed.example.com", modules=["test.good"], actor="mcp:claude",
                                    run_id="fixed-id"))
    assert events[0].run_id == "fixed-id"
    assert case.entity("domain:seed.example.com")["trust"] == "untrusted"
    assert case.audit(limit=50)[-1]["actor"] == "mcp:claude"


async def test_consumer_abort_cancels_modules(case: Case) -> None:
    gen = case.run("example.com", modules=["test.slow"])
    first = await gen.__anext__()
    assert first.kind == "started"
    await gen.aclose()
    assert case.store.runs()[-1]["status"] == "cancelled"
    assert case.verify_audit()[0]


def test_secret_lookup_cached_per_run(tmp_path, cfg, monkeypatch) -> None:
    from osint_os.core.evidence import EvidenceFiles
    from osint_os.core.runtime import Runtime
    from osint_os.core.store import Store
    n: list[str] = []
    monkeypatch.setattr("osint_os.core.runtime.lookup_secret", lambda name: n.append(name) or "k")
    rt = Runtime(case_name="c", store=Store(tmp_path / "db"), files=EvidenceFiles(tmp_path / "ev", 10**6),
                 config=cfg, case_settings={}, registry={})
    assert rt.secret_lookup("a") == rt.secret_lookup("a") == "k" and rt.secret_lookup("b") == "k"
    assert n == ["a", "b"]
    rt.store.close()


def test_module_cannot_set_local_path_attr(tmp_path, cfg) -> None:
    """attrs["path"] makes media modules read a local file: only the investigator's input sets it."""
    from osint_os.core.entities import Entity
    from osint_os.core.evidence import EvidenceFiles
    from osint_os.core.runtime import Runtime
    from osint_os.core.store import Store
    rt = Runtime(case_name="c", store=Store(tmp_path / "db"), files=EvidenceFiles(tmp_path / "ev", 10**6),
                 config=cfg, case_settings={}, registry={})
    stats = {"entities": 0, "relations": 0, "evidence": 0, "errors": 0}
    ev = rt._merge("r", "test.mod", Entity("image", "x.jpg", attrs={"path": "/etc/shadow", "k": "v"}), stats)
    assert ev is not None and "path" not in ev.data["attrs"] and ev.data["attrs"]["k"] == "v"
    rt.store.close()


async def test_module_http_deadline_is_its_time_budget(case: Case) -> None:
    import time as _time

    from osint_os.core.entities import Entity
    from osint_os.core.module import Module

    seen = {}

    class Budget(Module):
        name, title, description, category = "test.budget", "b", "b", "infra"
        input_types = frozenset({"domain"})
        timeout = 42.0

        async def run(self, ctx, entity):
            seen["left"] = ctx.http.deadline - _time.monotonic()
            yield Entity("keyword", "budget")

    case.registry = {"test.budget": Budget}
    await collect(case.run("example.com"))
    assert 40.0 < seen["left"] <= 42.0


class Notes(Module):
    name = "test.notes"
    title = description = "notes"
    category = "infra"
    input_types = frozenset({"domain", "keyword", "ip"})
    say: list = []

    async def run(self, ctx, entity):
        for f in self.say:
            yield f


@pytest.mark.parametrize(("say", "outcome"), [
    ([], "nothing"),
    ([LogEvent("info", "x", "no_result")], "nothing"),
    ([Entity("domain", "example.com"), LogEvent("info", "x", "no_result")], "nothing"),
    ([LogEvent("info", "x", "private_not_sent")], "not_checked"),
    ([Entity("domain", "example.com"), LogEvent("warning", "x", "list_missing")], "not_checked"),
    ([LogEvent("warning", "x", "list_missing"), LogEvent("info", "x", "no_result")], "not_checked"),
    ([Entity("domain", "example.com", attrs={"a": 1})], "found"),
    ([Entity("ip", "8.8.8.8"), LogEvent("warning", "x", "list_missing")], "found"),
])
async def test_outcome_and_notes_of_a_module(case: Case, say, outcome) -> None:
    case.registry = {"test.notes": type("N", (Notes,), {"say": say})}
    events = await collect(case.run("example.com"))
    done, = by_kind(events, "module_finished")
    assert done.data["outcome"] == outcome
    assert done.data["notes"] == [{"level": x.level, "message": "x", "code": x.code} for x in say
                                  if isinstance(x, LogEvent)]
    assert case.store.runs()[-1]["results"] == [
        {"module": "test.notes", "outcome": outcome, "notes": done.data["notes"], "code": ""}]
    assert "results" not in case.store.runs()[-1]["stats"]


async def test_notes_are_bounded_and_failures_are_kept(case: Case) -> None:
    say = [LogEvent("info", f"i{i} " + "x" * 900, "BAD code") for i in range(9)]
    say.append(LogEvent("warning", "late"))
    case.registry = {"test.notes": type("N", (Notes,), {"say": say}),
                     "test.expected": dummies.ExpectedErrorModule}
    events = await collect(case.run("example.com"))
    notes = by_kind(events, "module_finished")[0].data["notes"]
    assert len(notes) == 5 and max(len(n["message"]) for n in notes) == 300
    assert {"level": "warning", "message": "late", "code": ""} in notes     # a warning is never pushed out
    rows = {r["module"]: r for r in case.store.runs()[-1]["results"]}
    assert rows["test.expected"]["outcome"] == "failed" and rows["test.expected"]["code"] == "error"
    assert all(e.data.get("code", "") == "" for e in by_kind(events, "log"))


@pytest.mark.parametrize("type_,value,inside", [
    ("domain", "db01.corp.internal", True), ("domain", "printer.local", True),
    ("domain", "example.com", False),
    ("domain", "internal.example.com", False), ("email", "kim@mail.corp", True),
    ("email", "kim@example.com", False),
    ("url", "http://192.168.0.1/login", True), ("url", "http://nas.lan/", True),
    ("url", "https://1.1.1.1/", False), ("keyword", "http://intranet/hr/payroll", True),
    ("keyword", "http://printer:8080/x", True), ("keyword", r"\\fileserver.corp.internal\hr", True),
    ("keyword", "john@localhost", True), ("keyword", "login db01.corp.internal", True),
    ("url", "https://web.archive.org/web/2020/http://db01.corp.internal/x", True),
    ("username", "anna.home", False),
    ("url", "http://[2606:4700::1111]:80/", False), ("url", "http://[fd00::1]/x", True),
    ("keyword", "Samsung Electronics Co., Ltd.", False), ("person", "J. R. Smith", False),
])
def test_internal_names(type_, value, inside) -> None:
    assert internal_name(Entity(type_, value)) is inside


async def test_internal_name_is_not_sent_to_outside_services(case: Case) -> None:
    case.registry = REGISTRY
    names = ["infra.crtsh", "infra.rdap", "infra.wayback", "infra.waymore"]
    evs = await collect(case.run("db01.corp.internal", type="domain", modules=names))
    skipped = {e.module for e in evs if e.data.get("code") == "private_not_sent"}
    assert skipped == set(names)
    assert not {e.module for e in by_kind(evs, "module_started")} & skipped


def test_a_held_or_odd_rate_file_never_blocks(tmp_path) -> None:
    import fcntl
    import os

    from osint_os.core.ratelimit import _turn
    held = tmp_path / "rate-a"
    with held.open("w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        assert _turn(held, 5) == 0.05
    os.mkfifo(tmp_path / "rate-b")
    with pytest.raises(OSError):
        _turn(tmp_path / "rate-b", 5)


async def test_both_sides_say_it_whoever_was_read_first(case: Case) -> None:
    from osint_os.core.backlinks import agree
    from osint_os.core.entities import Relation
    me, home, mail = "account:https://m.example/@kim", "url:https://kim.example/", "email:kim@kim.example"
    for i in (me, home, mail):
        case.store.upsert_entity(Entity(*i.split(":", 1)))

    def say(src: str, dst: str, kind: str = "links_to", sure: str | None = "one_way") -> str | None:
        attrs = {"certainty": sure} if sure else {}
        return agree(case.store, case.store.upsert_relation(Relation(src, dst, kind, "m", attrs))
                     )["attrs"].get("certainty")

    assert say(me, home, sure=None) is None and say(home, me) == "one_way"      # a name search says nothing
    assert say(me, home, "mentions") == "both_ways"
    assert say(home, me) == "both_ways"                                         # read again: it stays
    assert {r["attrs"].get("certainty") for r in case.store.relations(home)} >= {"both_ways"}
    page = "url:https://m.example/@kim"         # the same profile, opened as a page
    case.store.upsert_entity(Entity("url", "https://m.example/@kim"))
    other = "url:https://shop.example/"
    case.store.upsert_entity(Entity("url", "https://shop.example/"))
    assert say(page, other) == "one_way" and say(other, me) == "both_ways"
    assert say(home, mail, "mentions") == say(mail, home, "mentions") == "one_way"
