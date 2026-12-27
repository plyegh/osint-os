"""A case that cannot be opened or written now is not damaged, and a run always gets its end (1.0.0)."""
from __future__ import annotations

import asyncio
import fcntl
import json
import os
import shutil
import sqlite3
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from osint_os import api
from osint_os.cli import main
from osint_os.core import removal, runtime
from osint_os.core.case import Case, cases_root
from osint_os.core.entities import Entity, Evidence
from osint_os.core.errors import CaseDamaged, CaseUnavailable
from osint_os.core.module import Module
from osint_os.core.report import render
from osint_os.core.store import Store


class Many(Module):
    name = "test.many"
    title = description = "many"
    category = "infra"
    input_types = frozenset({"domain"})

    async def run(self, ctx, entity):
        for i in range(200):
            yield Entity("keyword", f"word {i}", attrs={"text": "x" * 3000})
            await asyncio.sleep(0.005)


@pytest.fixture
def case(cfg) -> Iterator[Case]:
    with Case.create(cases_root(), "demo", config=cfg, registry={"test.many": Many}) as c:
        c.store.upsert_entity(Entity("domain", "example.com"))
        yield c


def _fill_up(store: Store) -> None:
    """The same error as on a full disk."""
    pages = store._conn.execute("PRAGMA page_count").fetchone()[0]
    store._conn.execute(f"PRAGMA max_page_count={pages}")


def _break(db: Path, table: str) -> None:
    with sqlite3.connect(db) as c:
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        page, size = c.execute("SELECT rootpage FROM sqlite_master WHERE name = ?", (table,)).fetchone()[0], \
            c.execute("PRAGMA page_size").fetchone()[0]
    c.close()
    with db.open("r+b") as fh:
        fh.seek((page - 1) * size)
        fh.write(b"\xff" * size)


# ------------------------------------------------------------------ E4
def test_a_full_disk_is_not_called_damaged(case: Case) -> None:
    _fill_up(case.store)
    with pytest.raises(CaseUnavailable, match="disk is full") as e:
        with case.store.tx() as c:
            for i in range(500):
                c.execute("INSERT INTO settings VALUES (?, ?)", (f"k{i}", "x" * 3000))
    assert e.value.code == "case_unavailable" and "rollback" not in str(e.value)
    case.store._conn.execute("PRAGMA max_page_count=1000000")
    case.store.set_settings({"title": "still good"})
    assert case.settings["title"] == "still good" and case.verify_database() == []


@pytest.mark.parametrize(("code", "error"), [
    (sqlite3.SQLITE_CORRUPT, CaseDamaged), (sqlite3.SQLITE_NOTADB, CaseDamaged),
    (sqlite3.SQLITE_CORRUPT | 1 << 8, CaseDamaged), (sqlite3.SQLITE_FULL, CaseUnavailable),
    (sqlite3.SQLITE_IOERR_WRITE, CaseUnavailable), (sqlite3.SQLITE_CANTOPEN, CaseUnavailable),
    (sqlite3.SQLITE_READONLY_DIRECTORY, CaseUnavailable), (sqlite3.SQLITE_BUSY, sqlite3.OperationalError)])
def test_only_two_errors_mean_damage(case: Case, code: int, error: type[Exception]) -> None:
    e = sqlite3.OperationalError("whatever")
    e.sqlite_errorcode = code
    with pytest.raises(error), case.store.tx():
        raise e


def test_a_part_of_a_transaction_is_undone_alone(case: Case) -> None:
    with case.store.tx():
        case.store.set_settings({"title": "kept"})
        with pytest.raises(KeyError), case.store.tx() as c:
            c.execute("DELETE FROM settings")
            raise KeyError
    assert case.settings["title"] == "kept"


# ------------------------------------------------------------------ E5
@pytest.mark.parametrize("table", ["entities", "audit", "evidence", "notes"])
def test_verify_looks_at_the_database(case: Case, capsys, table: str) -> None:
    case.add_note("domain:example.com", "x", "cli")
    assert main(["case", "verify", "demo"]) == 0
    assert capsys.readouterr().out.splitlines()[2] == "database: OK"
    case.close()
    _break(case.path / "case.db", table)
    assert main(["case", "verify", "demo"]) == 4
    lines = capsys.readouterr().out.splitlines()
    assert [x.partition(":")[0] for x in lines[:2]] == ["audit", "evidence"] and "database: DAMAGED" in lines


# ------------------------------------------------------------------ E6
def test_evidence_with_wrong_content_is_replaced(case: Case) -> None:
    sha, _ = case.files.put(b"the answer")
    before = case.files.path_for(sha).stat().st_ino
    case.files.put(b"the answer")
    assert case.files.path_for(sha).stat().st_ino == before         # good content is not written again
    case.files.path_for(sha).write_bytes(b"something else")
    case.files.put(b"the answer")
    assert case.files.verify(sha) and case.files.path_for(sha).stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("mask", [[], ["names"]])
def test_the_report_marks_evidence_that_is_missing_or_changed(case: Case, mask: list[str]) -> None:
    shas = [case.files.put(x)[0] for x in (b"good", b"gone", b"changed")]
    for n, sha in enumerate(shas):
        case.store.add_evidence(Evidence(sha, "m", size=4, retrieved_at=100.0 + n))
    good = render(case, "html", options={"mask": mask}).decode()
    assert "MISSING" not in good and "prove nothing" not in good
    case.files.path_for(shas[1]).unlink()
    case.files.path_for(shas[2]).write_bytes(b"other")
    for fmt in ("html", "md"):
        text = render(case, fmt, options={"mask": mask}).decode()
        assert text.count("THE FILE IS MISSING") == text.count("THE FILE WAS CHANGED") == 1
        assert "of these files are missing or were changed" in text
    assert "파일이 없음" in render(case, "html", "ko").decode()
    assert [e["state"] for e in json.loads(render(case, "json"))["evidence"]] == [
        "ok", "missing", "changed"]


# ------------------------------------------------------------------ E7
@pytest.fixture
def other_user() -> Iterator[Path]:
    """A folder of cases that belong to somebody else; the rest of the test has no rights of root."""
    root = Path(tempfile.mkdtemp(prefix="osint-test-"))
    me = os.geteuid()
    try:
        yield root
    finally:
        if me == 0:
            os.seteuid(0)
        for p in [root, *root.rglob("*")]:
            if p.is_dir():
                p.chmod(0o700)
        shutil.rmtree(root)


def _as_reader(root: Path, *hidden: str) -> None:
    for p in [root, *root.rglob("*")]:
        p.chmod(0o555 if p.is_dir() else 0o444)
    for name in hidden:
        (root / name).chmod(0)
    if os.geteuid() == 0:
        os.seteuid(65534)


def test_cases_that_can_only_be_read_are_listed(other_user: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("OSINT_CASES_DIR", str(other_user))
    monkeypatch.setenv("XDG_CONFIG_HOME", "/nonexistent")
    for name in ("one", "secret", "two"):
        with api.create_case(name, title=f"title {name}") as c:
            c.store.upsert_entity(Entity("domain", "example.com"))
    _as_reader(other_user, "secret")
    got = {c["name"]: c for c in api.list_cases(include_damaged=True)}
    assert [got[n]["entities"] for n in ("one", "two")] == [1, 1] and got["one"]["title"] == "title one"
    assert got["secret"]["unavailable"] is True and "damaged" not in got["secret"]
    assert [c["name"] for c in api.list_cases()] == ["one", "two"]
    assert main(["case", "list"]) == 4
    assert "NOT AVAILABLE: the case cannot be opened" in capsys.readouterr().out
    with api.open_case("one") as c:
        assert c.entity("domain:example.com") and c.gone() == {} and c.verify_audit()[0]
        with pytest.raises(CaseUnavailable):
            c.add_note("domain:example.com", "x", "cli")
    with pytest.raises(CaseUnavailable):
        api.open_case("secret")


def test_the_newest_part_of_a_case_is_never_left_out_in_silence(other_user: Path, monkeypatch) -> None:
    monkeypatch.setenv("OSINT_CASES_DIR", str(other_user))
    with api.create_case("one") as c:
        c.store.set_settings({"title": "newest"})
        log = Path(f"{c.store.path}-wal").read_bytes()
    Path(f"{c.store.path}-wal").write_bytes(log)            # as after a kill, without the -shm file
    _as_reader(other_user)
    with pytest.raises(CaseUnavailable):
        api.open_case("one")


def test_a_case_of_a_newer_version_is_not_damaged(case: Case) -> None:
    with case.store.tx() as c:
        c.execute("INSERT INTO schema_migrations VALUES (99, 0)")
    [row] = api.list_cases(include_damaged=True)
    assert row["unavailable"] is True and "newer" in row["error"]


# ------------------------------------------------------------------ E8
async def _collect(gen) -> list:
    return [ev async for ev in gen]


def _stored(case: Case) -> dict:
    with Store(case.path / "case.db") as store:
        return store.runs()[-1]


async def _until_ended(case: Case) -> dict:
    for _ in range(200):
        if (r := case.store.runs()[-1])["status"] != "running":
            return r
        await asyncio.sleep(0.02)
    raise AssertionError("the run has no end")


async def test_a_run_on_a_full_disk_ends_with_the_reason(case: Case, monkeypatch) -> None:
    monkeypatch.setattr(runtime, "RETRY", 0.05)
    _fill_up(case.store)
    with pytest.raises(CaseUnavailable, match="disk is full"):
        await _collect(case.run("example.com"))
    case.store._conn.execute("PRAGMA max_page_count=1000000")
    r = await _until_ended(case)
    assert r["status"] == "error" and "disk is full" in r["stats"]["reason"]
    text = render(case, "html", options={"appendix": ["log"]}).decode()
    assert "the run ended with an error: the case cannot be" in text and "stopped before its end" not in text
    assert case.verify_audit()[0]


async def test_a_lock_of_another_program_stops_nothing_else(case: Case, monkeypatch) -> None:
    """The event loop goes on, and the run gets its end when the lock is free."""
    monkeypatch.setattr("osint_os.core.store.BUSY_TIMEOUT", 0.4)
    monkeypatch.setattr(runtime, "RETRY", 0.05)
    longest, stop = 0.0, False

    async def heart() -> None:
        nonlocal longest
        while not stop:
            t = time.monotonic()
            await asyncio.sleep(0.01)
            longest = max(longest, time.monotonic() - t)

    beating = asyncio.create_task(heart())
    task = asyncio.create_task(_collect(case.run("example.com")))
    await asyncio.sleep(0.2)
    other = sqlite3.connect(case.path / "case.db", isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    with pytest.raises(sqlite3.OperationalError, match="locked"):
        await task
    assert case.store.runs()[-1]["status"] == "running"
    other.execute("ROLLBACK")
    other.close()
    r = await _until_ended(case)
    stop = True
    await beating
    assert r["status"] == "error" and "another program" in r["stats"]["reason"] and longest < 0.3
    assert case.remove_entity("domain:example.com", actor="cli")["wiped"] in (True, False)      # not refused


async def test_a_short_lock_costs_nothing(case: Case) -> None:
    task = asyncio.create_task(_collect(case.run("example.com")))
    await asyncio.sleep(0.2)
    other = sqlite3.connect(case.path / "case.db", isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    await asyncio.sleep(0.5)
    other.execute("ROLLBACK")
    other.close()
    assert (await task)[-1].data["status"] == "ok" and len(case.entities(type="keyword")) == 200


async def test_a_run_that_is_stopped_is_still_cancelled(case: Case) -> None:
    task = asyncio.create_task(_collect(case.run("example.com")))
    await asyncio.sleep(0.1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    r = case.store.runs()[-1]
    assert r["status"] == "cancelled" and "reason" not in r["stats"]


def test_opening_a_case_does_not_wait_for_a_lock(case: Case, monkeypatch) -> None:
    case.store.start_run("dead", "cli", "x", "domain:example.com", "passive", [])
    monkeypatch.setattr("osint_os.core.store.process_alive", lambda pid, start: False)
    other = sqlite3.connect(case.path / "case.db", isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    t = time.monotonic()
    api.open_case("demo").close()
    assert time.monotonic() - t < 2
    other.execute("ROLLBACK")
    other.close()
    with api.open_case("demo") as c:
        assert c.store.runs()[-1]["status"] == "interrupted"


# ------------------------------------------------------------------ E10
def test_leftovers_of_a_killed_program_go_at_the_next_start(case: Case, monkeypatch, tmp_path: Path) -> None:
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    root, folder = cases_root(), case.path / "evidence" / "ab"
    folder.mkdir()
    dirs = [root / ".new-abcdefg1", root / ".import-abcdefg1", temp / "osint-export-abcdefg1",
            temp / "osint-check-abcdefg1"]
    files = [folder / ".tmp-abcdefg1", case.path / "exports" / ".tmp-export-abcdefg1",
             case.path / "reports" / ".tmp-abcdefg1"]
    others = [root / ".import-my own", temp / "osint-notes", case.path / "exports" / "kept.zip"]
    young, held = folder / ".tmp-youngest", root / ".import-heldheld"
    for d in (*dirs, held, others[0]):
        d.mkdir()
    for f in (*files, *others[1:], young):
        f.write_text("x")
    for p in (*dirs, *files, *others, held):
        os.utime(p, (time.time() - 90_000,) * 2)
    fd = os.open(held, os.O_RDONLY)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        removal._tidied.clear()
        api.open_case("demo").close()
    finally:
        os.close(fd)
    assert not [p for p in (*dirs, *files) if p.exists()]
    assert all(p.exists() for p in (*others, young, held))


def test_files_of_the_investigator_are_never_taken_for_ours(case) -> None:
    """They can have any name, and unpacked ones an old date."""
    mine = [case.path / "files" / ".tmp-list.txt", case.path / "files" / ".tmp-abcdefg1" / "proof.txt",
            case.path / "exports" / ".tmp-ABCDEFGH"]
    for p in mine:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x")
        for q in (p, p.parent):
            os.utime(q, (1, 1))
    removal._tidied.clear()
    removal.tidy(case.path, case=True)
    assert all(p.is_file() for p in mine)
