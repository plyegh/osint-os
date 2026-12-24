"""0.4.0 contracts C2 (type, options), C3 (file identity), C4 (run states), C8 (title), damaged cases."""
from __future__ import annotations

import asyncio
import os
import signal
import sqlite3
import subprocess
import sys
import textwrap
import threading
import time
from collections import Counter
from pathlib import Path

import pytest

from osint_os import api, cli
from osint_os.core import schema
from osint_os.core.case import Case, resolve_input
from osint_os.core.entities import Entity, InvalidEntity
from osint_os.core.errors import CaseDamaged, SensitiveInput
from osint_os.core.module import Module, ModuleError
from osint_os.core.store import Store

from . import dummies


class OrgModule(Module):
    name, title, description, category = "test.org", "o", "o", "infra"
    input_types = frozenset({"organization", "phone"})

    async def run(self, ctx, entity):
        yield Entity("keyword", f"{entity.type}={entity.value} options={dict(ctx.settings['options'])}")


class FileModule(Module):
    """Like the media modules: writes attributes back under entity.value."""
    name, title, description, category = "test.file", "f", "f", "media"
    input_types = frozenset({"file", "image"})

    async def run(self, ctx, entity):
        yield Entity(entity.type, entity.value, attrs={"text": Path(entity.attrs["path"]).read_text()})
        ev = await ctx.save_evidence(entity.value.encode())
        yield ev


REG = {"test.org": OrgModule, "test.file": FileModule, "test.good": dummies.GoodModule}


@pytest.fixture
def case(tmp_path: Path, cfg):
    c = Case.create(tmp_path / "cases", "c4", config=cfg, registry=REG)
    yield c
    c.close()


async def collect(gen):
    return [ev async for ev in gen]


# ------------------------------------------------------------------ C2
async def test_given_type_replaces_detection(case: Case) -> None:
    ev = await collect(case.run("삼성전자", type="organization", options={"phone_country": "kr"}))
    assert ev[0].data["entity"]["id"] == "organization:삼성전자" and ev[-1].data["status"] == "ok"
    assert case.entity("keyword:organization=삼성전자 options={'phone_country': 'KR'}")
    with pytest.raises(InvalidEntity):
        await collect(case.run("삼성전자", type="ip"))
    for bad in ({"type": "nonsense"}, {"options": {"shell": "x"}}, {"options": {"phone_country": "Korea"}}):
        with pytest.raises(ValueError):
            await collect(case.run("삼성전자", **bad))
    assert len(case.store.runs()) == 1                              # refused input starts no run


async def test_run_without_a_module_is_not_ok(case: Case) -> None:
    ev = await collect(case.run("some words"))
    assert ev[-1].data["status"] == "nothing_to_run" and case.store.runs()[-1]["status"] == "nothing_to_run"
    ev = await collect(case.run("some words", modules=["test.org"]))
    assert ev[-1].data["status"] == "nothing_to_run"
    assert "does not accept input of type keyword" in ev[1].data["message"]
    assert ev[1].data["code"] == "bad_input"


async def test_identity_numbers_are_never_run_unasked(case: Case) -> None:
    with pytest.raises(SensitiveInput, match="resident registration number"):
        await collect(case.run("900101-1234567", allow_local_files=True))
    assert case.entities() == [] and case.store.runs() == []
    assert "900101" not in str(case.audit())
    assert resolve_input("900101-1234567", type="keyword", allow_local_files=True).type == "keyword"
    with pytest.raises(SensitiveInput):                             # nobody but the investigator decides that
        resolve_input("900101-1234567", type="keyword")


def test_file_names_are_files_not_domains(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "photos").mkdir()
    (tmp_path / "photos/a.jpg").write_bytes(b"x")
    (tmp_path / "notes.md").write_text("x")
    assert resolve_input("photos/a.jpg", allow_local_files=True).type == "image"
    assert resolve_input("notes.md", allow_local_files=True).attrs["path"].endswith("notes.md")  # a TLD
    assert resolve_input("gone.jpg", allow_local_files=True).type == "keyword"
    assert resolve_input("notes.md").type == "domain"               # AI callers learn nothing about files
    with pytest.raises(FileNotFoundError, match="file not found"):
        resolve_input("./gone.jpg", allow_local_files=True)
    with pytest.raises(FileNotFoundError):
        resolve_input("gone.jpg", allow_local_files=True, type="image")
    assert resolve_input("///filled.count.soap", allow_local_files=True).type == "keyword"
    assert resolve_input("/etc/passwd", allow_local_files=True, type="keyword").value == "/etc/passwd"
    with pytest.raises(ValueError, match="refusing"):
        resolve_input("/proc/self/environ", allow_local_files=True)


# ------------------------------------------------------------------ C3
async def test_same_name_other_content_is_another_entity(case: Case, tmp_path: Path) -> None:
    for d, text in (("x", "one"), ("y", "two"), ("z", "one")):
        (tmp_path / d).mkdir()
        (tmp_path / d / "사진 (1).jpg").write_text(text)
    for d in ("x", "y", "z", "y"):
        await collect(case.run(str(tmp_path / d / "사진 (1).jpg"), allow_local_files=True))
    ents = {e["value"]: e["attrs"] for e in case.entities(type="image")}
    assert set(ents) == {"사진 (1).jpg", "사진 (1).jpg (sha256:3fc4ccfe)"}
    assert ents["사진 (1).jpg"]["text"] == "one"
    assert ents["사진 (1).jpg (sha256:3fc4ccfe)"]["text"] == "two"
    assert ents["사진 (1).jpg"]["sha256"] != ents["사진 (1).jpg (sha256:3fc4ccfe)"]["sha256"]


async def test_old_case_file_without_a_hash(case: Case, tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("a")
    (tmp_path / "d").mkdir()
    (tmp_path / "d/a.txt").write_text("b")
    case.store.upsert_entity(Entity("file", "a.txt", attrs={"path": str(tmp_path / "a.txt")}))
    await collect(case.run(str(tmp_path / "a.txt"), allow_local_files=True))
    assert len(case.entities(type="file")) == 1 and case.entity("file:a.txt")["attrs"]["sha256"]
    await collect(case.run(str(tmp_path / "d/a.txt"), allow_local_files=True))
    assert len(case.entities(type="file")) == 2


async def test_pivot_on_a_changed_file_is_refused(case: Case, tmp_path: Path) -> None:
    f = tmp_path / "a.txt"
    f.write_text("a")
    await collect(case.run(str(f), allow_local_files=True))
    f.write_text("changed")
    with pytest.raises(ValueError, match="has changed"):
        await collect(case.pivot("file:a.txt", allow_local_files=True))


async def test_evidence_counted_once(case: Case, tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("a")
    ev = await collect(case.run(str(tmp_path / "a.txt"), allow_local_files=True))
    assert ev[-1].data["evidence"] == 1 and len([e for e in ev if e.kind == "evidence"]) == 1


# ------------------------------------------------------------------ C1: nothing answered
async def test_module_that_hides_failed_lookups_does_not_end_ok(case: Case, monkeypatch) -> None:
    import dns.resolver

    class Swallows(Module):
        name, title, description, category = "test.swallow", "s", "s", "infra"
        input_types = frozenset({"domain"})

        async def run(self, ctx, entity):
            for t in ("A", "MX"):
                try:
                    await ctx.dns.resolve(entity.value, t)
                except ModuleError:
                    ctx.log("warning", "failed")
            yield Entity("keyword", "kept")

    answers = iter([dns.resolver.NoNameservers(), dns.resolver.NoNameservers(),
                    dns.resolver.NoNameservers(), dns.resolver.NXDOMAIN()])

    async def resolve(self, *a, **kw):
        raise next(answers)
    monkeypatch.setattr("dns.asyncresolver.Resolver.resolve", resolve)
    case.registry = {"test.swallow": Swallows}
    ev = await collect(case.run("example.com"))
    err = [e for e in ev if e.kind == "module_error"]
    assert err and err[0].data["code"] == "offline" and ev[-1].data["status"] == "partial"
    assert case.entity("keyword:kept")
    ev = await collect(case.run("example.com"))                      # one answer is enough
    assert ev[-1].data["status"] == "ok"


# ------------------------------------------------------------------ C4
def _child_run(case: Case, run_id: str) -> None:
    """A process that begins a run and dies without finishing it."""
    code = ("import os,sys\nfrom pathlib import Path\nfrom osint_os.core.store import Store\n"
            "s=Store(Path(sys.argv[1]))\ns.start_run(sys.argv[2],'cli','x','keyword:x','passive',[])\n"
            "s.audit_append('cli','run.start',{'run_id':sys.argv[2]})\nos._exit(9)\n")
    subprocess.run([sys.executable, "-c", code, str(case.path / "case.db"), run_id], check=False, timeout=30)


def test_dead_runs_are_marked_interrupted(case: Case, tmp_path: Path) -> None:
    _child_run(case, "dead")
    case.store.start_run("alive", "cli", "y", "keyword:y", "passive", [])
    with case.store.tx() as c:                                       # rows as 0.3.0 wrote them
        for rid, started in (("old", 1000.0), ("recent", time.time())):
            c.execute("INSERT INTO runs(id, actor, input, level_max, started)"
                      " VALUES (?,'cli','z','passive',?)",
                      (rid, started))
    assert {r["status"] for r in case.store.runs()} == {"running"}
    assert all("owner" not in r["stats"] for r in case.store.runs())
    with Case.open(tmp_path / "cases", "c4") as again:
        runs = {r["id"]: r for r in again.store.runs()}
        assert {k: r["status"] for k, r in runs.items()} == {
            "dead": "interrupted", "alive": "running", "old": "interrupted", "recent": "running"}
        assert runs["dead"]["started"] <= runs["dead"]["finished"] <= time.time()
        rows = [a for a in again.audit() if a["action"] == "run.interrupted"]
        assert {a["params"]["run_id"] for a in rows} == {"dead", "old"} and again.verify_audit()[0]
    with Case.open(tmp_path / "cases", "c4") as again:
        assert len([a for a in again.audit() if a["action"] == "run.interrupted"]) == 2


@pytest.mark.parametrize("sig,rc", [(signal.SIGTERM, 143), (signal.SIGHUP, 129), (signal.SIGINT, 130)])
def test_signals_stop_a_run_cleanly(tmp_path: Path, sig, rc) -> None:
    script = tmp_path / "s.py"
    script.write_text(textwrap.dedent("""
        import asyncio, sys
        import osint_os.core.runtime as rt
        from osint_os import cli
        from osint_os.core.module import Module
        class M(Module):
            name = title = description = "test.wait"; category = "infra"; input_types = frozenset({"keyword"})
            async def run(self, ctx, e):
                try:
                    await asyncio.sleep(30)
                finally:
                    print("CLEANED", flush=True)
                yield
        rt.default_registry = lambda: {"test.wait": M}
        cli.main(["case", "new", "sig"])
        sys.exit(cli.main(["run", "some words"]))
    """))
    p = subprocess.Popen([sys.executable, str(script)], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True)
    assert p.stdout is not None
    for line in p.stdout:
        if "> test.wait" in line:
            break
    p.send_signal(sig)
    out, err = p.communicate(timeout=20)
    assert p.returncode == rc and "CLEANED" in out and "Traceback" not in err, err
    with api.open_case("sig") as c:
        assert [r["status"] for r in c.store.runs()] == ["cancelled"]


# ------------------------------------------------------------------ first open, damaged and emptied cases
def test_concurrent_first_open(tmp_path: Path) -> None:
    results: Counter[str] = Counter()
    for i in range(15):
        path, barrier = tmp_path / f"{i}.db", threading.Barrier(6)

        def open_it(path=path, barrier=barrier) -> None:
            barrier.wait()
            try:
                s = Store(path)
                assert s.count("entities") == 0
                assert schema.schema_version(s._conn) == len(schema.MIGRATIONS)
                s.close()
                results["ok"] += 1
            except Exception as e:  # noqa: BLE001 - counted
                results[repr(e)] += 1
        threads = [threading.Thread(target=open_it) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert results == {"ok": 90}


def test_listing_while_cases_are_created(monkeypatch) -> None:
    stop, seen = threading.Event(), []

    def poll() -> None:
        while not stop.is_set():
            try:
                seen.extend(c for c in api.list_cases(include_damaged=True) if c.get("damaged"))
            except Exception as e:  # noqa: BLE001
                seen.append(e)
    threads = [threading.Thread(target=poll) for _ in range(3)]
    for t in threads:
        t.start()
    for i in range(25):
        api.create_case(f"n{i}", title="t").close()
    stop.set()
    for t in threads:
        t.join()
    assert seen == [] and len(api.list_cases()) == 25


def test_damaged_case_does_not_hide_the_others(capsys) -> None:
    for n in ("good", "garbage", "emptied"):
        api.create_case(n).close()
    root = api.cases_root()
    (root / "garbage/case.db").write_bytes(os.urandom(8192))
    (root / "emptied/case.db").write_bytes(b"")
    assert [c["name"] for c in api.list_cases()] == ["good"]
    assert {c["name"]: c.get("damaged", False) for c in api.list_cases(include_damaged=True)} == {
        "good": False, "garbage": True, "emptied": True}
    for n in ("garbage", "emptied"):
        with pytest.raises(CaseDamaged):
            api.open_case(n)
        assert cli.main(["case", "verify", n]) == 4
    assert (root / "emptied/case.db").read_bytes() == b""            # not turned into a new, valid case
    assert cli.main(["case", "list"]) == 4
    out = capsys.readouterr()
    assert out.out.count("DAMAGED") == 2 and "intact" not in out.out


def test_verify_sees_an_empty_log_and_unlisted_files(tmp_path: Path, capsys) -> None:
    with api.create_case("v") as c:
        sha, _ = c.files.put(b"left over")
        assert c.verify_evidence() == [(sha, "not listed in the case")]
    assert cli.main(["case", "verify", "v"]) == 4 and "not listed" in capsys.readouterr().out
    with api.open_case("v") as c:
        c.store._conn.execute("DROP TRIGGER audit_no_delete")
        c.store._conn.execute("DELETE FROM audit")
        assert c.verify_audit() == (False, "the audit log is empty")


def test_failed_creation_leaves_nothing(monkeypatch) -> None:
    def full(self, *a, **kw):
        raise sqlite3.OperationalError("database or disk is full")
    with monkeypatch.context() as m:
        m.setattr(Store, "audit_append", full)
        assert cli.main(["case", "new", "x"]) == 4
    assert not any(api.cases_root().iterdir())
    api.create_case("x").close()


def test_locked_database_is_one_clear_line(monkeypatch, capsys) -> None:
    api.create_case("l").close()
    monkeypatch.setattr("osint_os.core.store.BUSY_TIMEOUT", 0.1)
    other = sqlite3.connect(api.cases_root() / "l/case.db", isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    assert cli.main(["run", "some words", "--case", "l"]) == 4
    other.close()
    assert capsys.readouterr().err.strip().endswith("(another program is writing to this case; try again)")


# ------------------------------------------------------------------ C8
def test_title_and_generated_name() -> None:
    with api.create_case(title=" 박서준\n사건 ") as a, api.create_case(title="둘") as b:
        day = time.strftime("%Y%m%d")
        assert (a.name, b.name) == (f"case-{day}-1", f"case-{day}-2")
        assert a.settings["title"] == "박서준 사건"
        a.update_settings(title="새 제목", actor="gui")
    assert [c["title"] for c in api.list_cases()] == ["새 제목", "둘"]
    with pytest.raises(ValueError):
        api.create_case(title="x" * 121)


def test_parallel_name_generation() -> None:
    names: list[str] = []
    threads = [threading.Thread(target=lambda: names.append(_named())) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(set(names)) == 8


def _named() -> str:
    with api.create_case(title="x") as c:
        return c.name


def test_abandoned_consumer_still_closes_the_run(case: Case) -> None:
    async def go() -> None:
        gen = case.run("(주)카카오")
        await gen.__anext__()
        await gen.aclose()
    asyncio.run(go())
    assert case.store.runs()[-1]["status"] == "cancelled"


# ------------------------------------------------------------------ review of 0.4.0
async def test_identity_number_in_a_file_name_is_starred_out(case: Case, tmp_path: Path) -> None:
    f = tmp_path / "900101-1234567 홍길동.txt"
    f.write_text("a")
    ev = await collect(case.run(str(f), allow_local_files=True))
    assert ev[0].data["entity"]["id"] == "file:900101-******* 홍길동.txt" and ev[-1].data["status"] == "ok"
    assert ev[1].kind == "log" and "Rename the file" in ev[1].data["message"]
    assert "900101-1234567" not in str([case.audit(), case.store.runs(), case.timeline(), case.findings()])
    for fmt in ("html", "md", "json"):
        assert "900101-1234567" not in case.report(fmt).read_text()
    assert (await collect(case.pivot(ev[0].data["entity"]["id"], allow_local_files=True)))[-1].data[
        "status"] == "ok"                                           # the real path is still known


async def test_old_case_file_changed_since_is_another_entity(case: Case, tmp_path: Path) -> None:
    f = tmp_path / "a.txt"
    f.write_text("new content")
    case.store.upsert_entity(Entity("file", "a.txt", attrs={"path": str(f), "text": "old"}, first_seen=1000.0,
                                    last_seen=1000.0))
    await collect(case.run(str(f), allow_local_files=True))
    assert len(case.entities(type="file")) == 2 and case.entity("file:a.txt")["attrs"]["text"] == "old"


async def test_a_run_counts_what_it_found_not_its_input(case: Case) -> None:
    class Repeats(Module):
        name, title, description, category = "test.repeats", "r", "r", "infra"
        input_types = frozenset({"keyword"})

        async def run(self, ctx, entity):
            for value in (entity.value, "a", "a", entity.value, "b"):
                yield Entity("keyword", value)
    case.registry = {"test.repeats": Repeats}
    ev = await collect(case.run("some words"))
    assert ev[-1].data["entities"] == 2 and case.store.runs()[-1]["stats"]["entities"] == 2
    from osint_os.studio.streams import RunState
    st = RunState("c4", "r")
    for e in ev:
        st.publish(e.to_dict())
    assert st.summary()["entities"] == 2


def test_run_of_another_pid_namespace_is_not_called_dead(case: Case, tmp_path: Path) -> None:
    _child_run(case, "elsewhere")
    with case.store.tx() as c:
        c.execute("UPDATE runs SET stats_json = json_set(stats_json, '$.owner.pidns', 1)")
    with Case.open(tmp_path / "cases", "c4") as again:
        assert again.store.runs()[0]["status"] == "running"
        with again.store.tx() as c:
            c.execute("UPDATE runs SET started = ?", (time.time() - 90_000,))
        assert again.store.mark_interrupted() == 1                  # nobody runs for a day


def test_titles(tmp_path: Path, cfg) -> None:
    with Case.create(tmp_path / "cases", title=None, config=cfg) as c:
        assert c.settings["title"] == ""
        c.update_settings(title="사건\u202egnp\u200b.exe\n2")
        assert c.settings["title"] == "사건gnp.exe 2"
        c.update_settings(title="900101-1234567 홍길동.pdf")
        assert c.settings["title"] == "900101-******* 홍길동.pdf" and "1234567" not in str(c.audit())
        for blank in ("  ", "\u202e", None):
            with pytest.raises(ValueError):
                c.update_settings(title=blank)


async def test_unknown_country_is_refused_before_the_run(case: Case) -> None:
    with pytest.raises(ValueError, match="phone_country"):
        await collect(case.run("010-1234-5678", options={"phone_country": "ZZ"}))
    assert case.store.runs() == []


def test_international_host_in_a_url_is_in_scope() -> None:
    from osint_os.core.egress import target_host
    from osint_os.core.scope import in_scope, parse_scope
    scope = parse_scope(["münchen.de", "2001:db8::/32"])
    assert target_host(Entity("url", "https://www.münchen.de/x")) == "www.xn--mnchen-3ya.de"
    assert in_scope(Entity("url", "https://münchen.de/"), scope)
    assert in_scope(Entity("url", "http://[2001:db8::1]:8080/"), scope)
    assert not in_scope(Entity("url", "https://munchen.de/"), scope)
