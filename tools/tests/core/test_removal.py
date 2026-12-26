"""Taking an item out of a case and deleting a case (docs/releases/0.9.0.md, A3)."""

from __future__ import annotations

import asyncio
import os
import sqlite3
import time
from pathlib import Path

import pytest

from osint_os import api, cli
from osint_os.core import fsutil, removal
from osint_os.core.case import Case
from osint_os.core.entities import ENTITY_TYPES, Entity, Evidence, Relation
from osint_os.core.importer import problem
from osint_os.core.module import Module
from osint_os.core.watch import case_names, run_due

VALUES = {
    "domain": "secret-a.example",
    "ip": "203.0.113.77",
    "netblock": "198.51.100.0/24",
    "asn": "AS64500",
    "url": "https://b.example/secret-path",
    "email": "geheim@example.org",
    "username": "geheimnutzer",
    "account": "mastodon:geheim_konto",
    "person": "Gerda Geheim",
    "organization": "Geheim GmbH",
    "phone": "+821055512345",
    "certificate": "ab" * 32,
    "technology": "secrettech 1.2",
    "file": "geheim.txt",
    "image": "geheim.jpg",
    "geo": "37.512345,127.054321",
    "hash": "cd" * 32,
    "crypto_address": "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
    "keyword": "geheimwort",
    "aircraft": "3c6444",
    "vessel": "IMO 9074729",
}
SHA_REL = "ef" * 32


def ident(type_: str) -> str:
    return Entity(type_, VALUES[type_]).id


@pytest.fixture
def case():
    with Case.create(api.cases_root(), "rich") as c:
        yield c


def fill(c: Case) -> dict[str, str]:
    """One item of every type, tied to the next one, each with a note, evidence, a run, a verdict, a watch,
    changes and an approval. Returns what evidence is whose."""
    s, own = c.store, {}
    ids = {t: ident(t) for t in VALUES}
    copy = c.path / "files" / "geheim.txt"
    copy.parent.mkdir(exist_ok=True)
    copy.write_bytes(b"the copy")
    for t in VALUES:
        a = (
            {"marker": f"MARK-{t}-MARK", "sha256": "0" * 64}
            if t in ("file", "image")
            else {"marker": f"MARK-{t}-MARK"}
        )
        if t == "file":
            a |= {"path": str(copy), "fields": {"이름": "Gerda"}, "dates": ["2024-01-02"]}
        if t == "email":
            a["disposable"] = True
        s.upsert_entity(Entity(t, VALUES[t], attrs=a, sources=["test.m"]))
    shared = c.files.put(b"shared")[0]
    s.add_evidence(Evidence(shared, "test.m", size=6, entity_ids=list(ids.values())))
    names = list(VALUES)
    for i, t in enumerate(names):
        eid, other = ids[t], ids[names[(i + 1) % len(names)]]
        role = (
            {"role": "video_frame"}
            if t == "image"
            else {"role": "looks_alike", "distance": 3}
            if t == "file"
            else {"evidence": SHA_REL}
        )
        s.upsert_relation(
            Relation(eid, other, "derived_from" if t == "image" else "links_to", "test.m", role)
        )
        s.upsert_relation(Relation(ids["image"], eid, "located_at", "media.exif"))
        own[t] = c.files.put(f"only {t}".encode())[0]
        s.add_evidence(
            Evidence(own[t], "test.m", size=len(f"only {t}"), entity_ids=[eid], url=f"https://x.example/{t}")
        )
        c.add_note(eid, f"note on {t}", "cli")
        s.start_run(f"run-{t}", "cli", VALUES[t], eid, "passive", ["test.m"])
        s.finish_run(
            f"run-{t}",
            "partial",
            {
                "modules": 1,
                "errors": 1,
                "results": [
                    {
                        "module": "test.m",
                        "code": "",
                        "outcome": "not_checked",
                        "notes": [{"level": "info", "message": f"about {VALUES[t]}", "code": "offline"}],
                    }
                ],
            },
        )
        s.audit_append(
            "cli",
            "module.error",
            {"run_id": f"run-{t}", "module": "test.m", "code": "error", "message": f"no {VALUES[t]}"},
        )
        c.create_approval(
            actor="mcp:x",
            tool="pivot:direct",
            args={"action": "pivot", "target": VALUES[t], "level": "direct", "entity": eid},
        )
    with s.tx() as x:
        for n, t in enumerate(t for t in VALUES if t not in ("file", "image")):
            eid, other = ids[t], ids["phone" if t != "phone" else "email"]
            x.execute(
                "INSERT INTO watches VALUES (?,?,'[\"test.m\"]','daily',5,6,'run-ip','[]',0,3)", (n + 1, eid)
            )
            x.execute("INSERT INTO watch_modules VALUES (?,'test.m','[]',0,0)", (n + 1,))
            for item in (eid, other, f"{eid}\tlinks_to\t{other}"):
                x.execute("INSERT INTO watch_items VALUES (?,'test.m',?,'{}',1)", (n + 1, item))
            for kind, subject in (
                ("changed", eid),
                ("removed", other),
                ("added", f"{eid} -links_to-> {other}"),
            ):
                x.execute(
                    "INSERT INTO changes(watch_id,entity_id,run_id,ts,module,kind,subject,attr,old_json)"
                    " VALUES (?,?,?,7,'test.m',?,?,'a','\"old\"')",
                    (n + 1, eid, f"run-{t}", kind, subject),
                )
    for f in c.findings():
        c.set_finding_status(f["id"], "confirmed" if f["kind"] != "module_failed" else "rejected", "cli")
    c.save_report_draft({"summary": "my text", "appendix": ["values", "log"]})
    return own


def everywhere(c: Case, text: str) -> list[str]:
    """Tables, except for the audit log, that hold ``text``."""
    out = []
    for (table,) in c.store._q("SELECT name FROM sqlite_master WHERE type = 'table' AND name != 'audit'"):
        if any(text in str(v) for row in c.store._q(f"SELECT * FROM {table}") for v in row):
            out.append(table)
    return out


def show_all(c: Case, base: Path) -> None:
    """Every page, report, export; and the archive can be imported."""
    for fmt in ("html", "md", "json"):
        for lang in ("en", "ko"):
            for mask in ([], ["phones", "emails", "names"]):
                c.report(
                    fmt,
                    lang=lang,
                    options={"mask": mask, "appendix": ["values", "log"]},
                    out=base / f"r.{fmt}",
                )
    for fmt in ("csv", "graphml", "stix", "geojson"):
        assert c.export_data(fmt, base / f"d-{fmt}").stat().st_size
    c.timeline(), c.graph(roles=True), c.changes(), c.watches(), c.gone(), c.watch_checks(), c.findings()
    c.approvals(), c.audit(), c.store.runs(), c.store.failed_modules()
    for e in c.entities():
        c.entity(e["id"]), c.watch_sources(e["id"])
    assert c.verify_audit()[0] and c.verify_evidence() == []
    archive = c.export(base / "a.tar.zst")
    assert problem(archive) is None
    with api.import_case(archive, name="again", actor="cli") as again:
        assert {e["id"] for e in again.entities()} == {e["id"] for e in c.entities()}
        assert again.verify_audit()[0]


def test_the_rich_case_has_every_type() -> None:
    assert set(VALUES) == set(ENTITY_TYPES)


@pytest.mark.parametrize("type_", sorted(VALUES))
def test_an_item_of_each_type(case: Case, tmp_path: Path, type_: str) -> None:
    own = fill(case)
    eid, n = ident(type_), case.store.count("entities")
    ties = len(case.store.relations(eid))
    done = case.remove_entity(eid, actor="gui")
    assert done == {
        "relations": ties,
        "notes": 1,
        "evidence": 1,
        "files": int(type_ == "file"),
        "wiped": True,
    }
    assert case.store.count("entities") == n - 1 and case.entity(eid) is None
    assert not case.files.path_for(own[type_]).exists()
    assert case.store.get_evidence(own[type_]) is None
    assert len(case.evidence()) == n  # the others and the shared one
    assert eid not in case.evidence()[0]["entity_ids"]
    assert (case.path / "files" / "geheim.txt").exists() == (type_ != "file")
    value = eid.partition(":")[2]
    assert everywhere(case, eid) == [] and everywhere(case, value) == []
    for f in case.path.glob("case.db*"):
        assert f"MARK-{type_}-MARK".encode() not in f.read_bytes(), f.name
    last = case.audit()[-1]
    assert (last["action"], last["actor"], last["params"]["entity"]) == ("entity.remove", "gui", eid)
    show_all(case, tmp_path)
    with pytest.raises(LookupError):
        case.remove_entity(eid, actor="gui")


def test_all_items_one_after_the_other(case: Case, tmp_path: Path) -> None:
    fill(case)
    for t in VALUES:
        case.remove_entity(ident(t), actor="cli")
    assert [
        case.store.count(t)
        for t in ("entities", "relations", "evidence", "notes", "watches", "changes", "approvals")
    ] == [0] * 7
    assert case.files.stored() == [] and case.store.count("runs") == len(VALUES)
    show_all(case, tmp_path)


def test_evidence_that_others_name(case: Case) -> None:
    s = case.store
    for v in ("a.example", "b.example", "c.example"):
        s.upsert_entity(Entity("domain", v))
    named, tied, mine, unused, foreign = (case.files.put(x)[0] for x in (b"1", b"2", b"3", b"4", b"5"))
    s.start_run("r1", "cli", "a.example", "domain:a.example", "passive", ["test.m"])
    for sha in (named, tied, mine, unused):
        s.add_evidence(Evidence(sha, "test.m", size=1))
    s.add_evidence(Evidence(foreign, "test.other", size=1))  # not of a module of this run
    s.finish_run("r1", "ok", {})
    s.upsert_entity(Entity("domain", "a.example", attrs={"evidence": [named, mine]}))
    s.upsert_entity(Entity("domain", "b.example", attrs={"evidence": [named]}))
    s.upsert_relation(Relation("domain:b.example", "domain:c.example", "links_to", "m", {"evidence": tied}))
    assert case.remove_entity("domain:a.example", actor="cli")["evidence"] == 2
    assert {e["sha256"] for e in case.evidence()} == {named, tied, foreign} == set(case.files.stored())


def test_evidence_of_two_runs_at_the_same_time_stays(case: Case) -> None:
    s = case.store
    for v in ("a.example", "b.example"):
        s.upsert_entity(Entity("domain", v))
        s.start_run(v, "cli", v, f"domain:{v}", "passive", ["test.m"])
    sha = case.files.put(b"whose?")[0]
    s.add_evidence(Evidence(sha, "test.m", size=1))
    for v in ("a.example", "b.example"):
        s.finish_run(v, "ok", {})
    assert case.remove_entity("domain:a.example", actor="cli")["evidence"] == 0
    assert case.files.verify(sha)


def test_the_file_of_the_investigator_is_not_touched(case: Case, tmp_path: Path) -> None:
    mine = tmp_path / "mine.txt"
    mine.write_text("x")
    (case.path / "files").mkdir()
    link = case.path / "files" / "link.txt"
    link.symlink_to(mine)
    paths = {
        "o.txt": str(mine),
        "l.txt": str(link),
        "u.txt": f"{case.path}/files/../case.db",
        "d.txt": str(case.path / "files"),
        "n.txt": "x\0y",
        "z.txt": 5,
    }
    for name, path in paths.items():
        case.store.upsert_entity(Entity("file", name, attrs={"path": path}))
        assert case.remove_entity(f"file:{name}", actor="cli")["files"] == 0
    assert mine.exists() and (case.path / "case.db").exists()


def test_a_copy_that_two_items_use_stays(case: Case) -> None:
    (case.path / "files").mkdir()
    copy = case.path / "files" / "a.txt"
    copy.write_text("x")
    for name in ("a.txt", "b.txt"):
        case.store.upsert_entity(Entity("file", name, attrs={"path": str(copy)}))
    assert case.remove_entity("file:a.txt", actor="cli")["files"] == 0 and copy.exists()
    assert case.remove_entity("file:b.txt", actor="cli")["files"] == 1 and not copy.exists()


def test_what_was_derived_stays(case: Case) -> None:
    s = case.store
    s.upsert_entity(Entity("file", "v.mp4", attrs={"frame_times": ["00:00:01"]}))
    s.upsert_entity(Entity("image", "v.mp4 0:01"))
    s.upsert_relation(
        Relation("image:v.mp4 0:01", "file:v.mp4", "derived_from", "media.frames", {"role": "video_frame"})
    )
    sha = case.files.put(b"\xff\xd8\xffpicture")[0]
    s.add_evidence(
        Evidence(
            sha,
            "media.frames",
            content_type="image/jpeg",
            size=9,
            entity_ids=["file:v.mp4", "image:v.mp4 0:01"],
        )
    )
    case.remove_entity("file:v.mp4", actor="cli")
    frame = case.entity("image:v.mp4 0:01")
    assert frame is not None and case.frame_path(frame) == case.files.path_for(sha)


def test_other_verdicts_and_similar_names_stay(case: Case) -> None:
    s = case.store
    for v in ("Anna Eins", "Anna Zwei"):
        s.upsert_entity(Entity("person", v, sources=["m"]))
    first = next(f for f in case.findings() if f["kind"] == "contacts")
    case.set_finding_status(first["id"], "confirmed", "cli")
    s.upsert_entity(Entity("person", "Anna Drei", sources=["m"]))
    case.set_finding_status(
        next(f["id"] for f in case.findings() if f["status"] == "open"), "rejected", "cli"
    )
    s.upsert_entity(Entity("person", "Anna", sources=["m"]))
    with s.tx() as c:
        c.execute(
            "INSERT INTO changes(watch_id,entity_id,run_id,ts,module,kind,subject) VALUES"
            " (1,'person:Anna Eins','r',1,'m','added','person:Anna Eins')"
        )
    case.remove_entity("person:Anna", actor="cli")
    assert s.count("changes") == 1
    case.remove_entity("person:Anna Eins", actor="cli")
    case.remove_entity("person:Anna Zwei", actor="cli")
    assert [(f["status"], f["params"]["values"]) for f in case.findings()] == [("rejected", ["Anna Drei"])]


def test_a_masked_report_still_hides_a_removed_person(case: Case, tmp_path: Path) -> None:
    s = case.store
    s.upsert_entity(Entity("person", "Gerda Geheim"))
    s.upsert_entity(Entity("file", "a.txt", attrs={"text": "Then Gerda Geheim left the house."}))
    case.remove_entity("person:Gerda Geheim", actor="cli")
    opts = {"mask": ["names"], "appendix": ["values", "log"]}
    for fmt in ("json", "html", "md"):
        assert "Geheim" not in case.report(fmt, out=tmp_path / f"r.{fmt}", options=opts).read_text()
    assert "Geheim" in case.report("json", out=tmp_path / "open.json").read_text()


def test_a_grown_database_holds_nothing_of_it(case: Case) -> None:
    s = case.store
    with s.tx() as c:
        for i in range(1500):
            e = Entity(
                "keyword",
                f"{i * 7919 % 1500:05d}-w",
                attrs={"m": f"SECRET{i * 7919 % 1500:05d}" + "x" * [0, 90, 900, 9000][i % 4]},
            )
            s._upsert_entity(c, e)
    for i in (3, 700, 1499):
        assert case.remove_entity(f"keyword:{i:05d}-w", actor="cli")["wiped"]
        assert not any(b"SECRET%05d" % i in f.read_bytes() for f in case.path.glob("case.db*"))


def test_full_disk_is_said_and_the_item_is_gone(case: Case, monkeypatch: pytest.MonkeyPatch) -> None:
    case.store.upsert_entity(Entity("keyword", "x"))
    monkeypatch.setattr(removal, "_wipe", lambda store: False)
    assert case.remove_entity("keyword:x", actor="cli")["wiped"] is False
    assert case.entity("keyword:x") is None


def test_a_reader_in_the_way_is_said(case: Case) -> None:
    case.store.upsert_entity(Entity("keyword", "x"))
    case.store._conn.execute("PRAGMA busy_timeout = 50")
    other = sqlite3.connect(case.path / "case.db", isolation_level=None)
    other.execute("BEGIN")
    other.execute("SELECT * FROM entities").fetchall()
    assert case.remove_entity("keyword:x", actor="cli")["wiped"] is False
    other.close()


@pytest.mark.parametrize("actor", ["mcp:x", "ai:claude", "system", ""])
def test_only_the_investigator(case: Case, actor: str) -> None:
    case.store.upsert_entity(Entity("keyword", "x"))
    with pytest.raises(PermissionError):
        case.remove_entity("keyword:x", actor=actor)
    with pytest.raises(PermissionError):
        api.delete_case("rich", actor=actor)
    assert case.entity("keyword:x")


class Wait(Module):
    name = "test.wait"
    title = description = "w"
    category = "infra"
    input_types = frozenset({"domain"})
    act = None

    async def run(self, ctx, entity):
        type(self).act()
        yield Entity("keyword", "k")


def test_not_while_a_run_goes_on(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = []

    def act() -> None:
        for call in (
            lambda: case.remove_entity("domain:a.example", actor="gui"),
            lambda: api.delete_case("busy", actor="gui"),
        ):
            with pytest.raises(api.CaseBusy) as e:
                call()
            seen.append(e.value.code)

    monkeypatch.setattr(Wait, "act", staticmethod(act))

    async def go() -> None:
        async for _ in case.run("a.example"):
            pass

    with Case.create(api.cases_root(), "busy", registry={"test.wait": Wait}) as case:
        asyncio.run(go())
        assert seen == ["run_active"] * 2 and case.entity("keyword:k")
        # a run whose process is gone is no obstacle
        case.store.start_run("dead", "cli", "x", "domain:a.example", "passive", [])
        with case.store.tx() as c:
            c.execute(
                'UPDATE runs SET stats_json = \'{"owner": {"pid": 1, "start": 1, "boot": "other"}}\''
                " WHERE id = 'dead'"
            )
        case.remove_entity("domain:a.example", actor="gui")
    api.delete_case("busy", actor="gui")
    assert list(api.cases_root().iterdir()) == []


# --------------------------------------------------------------------------- the whole case
def test_delete_a_case(case: Case) -> None:
    fill(case)
    case.close()
    Case.create(api.cases_root(), "other").close()
    api.delete_case("rich", actor="cli")
    assert [p.name for p in api.cases_root().iterdir()] == ["other"]
    with pytest.raises(api.CaseNotFound):
        api.delete_case("rich", actor="cli")


def test_delete_refuses_everything_that_is_no_case(tmp_path: Path) -> None:
    root = api.cases_root()
    with Case.create(tmp_path / "outside", "victim") as v:
        victim = v.path
    root.mkdir()
    (root / "link").symlink_to(victim)
    (root / "inner").mkdir()
    (root / "inner" / "case.db").symlink_to(victim / "case.db")
    (root / "empty").mkdir()
    for name in ("link", "inner", "empty", "none"):
        with pytest.raises(api.CaseNotFound):
            api.delete_case(name, actor="cli")
    for name in ("../outside/victim", "..", ".", "", "/etc", "a/b", ".deleted-x", "link/"):
        with pytest.raises(api.InvalidCaseName):
            api.delete_case(name, actor="cli")
    assert (victim / "case.db").is_file()
    assert sorted(p.name for p in root.iterdir()) == ["empty", "inner", "link"]
    with sqlite3.connect(victim / "case.db") as c:
        assert not c.execute("SELECT 1 FROM sqlite_master WHERE name LIKE 'deleted%'").fetchone()


def test_a_link_inside_the_case_is_not_followed(tmp_path: Path, case: Case) -> None:
    keep = tmp_path / "keep"
    keep.mkdir()
    (keep / "x").write_text("x")
    (case.path / "files").symlink_to(keep)
    case.close()
    api.delete_case("rich", actor="cli")
    assert (keep / "x").exists() and not case.path.exists()


def test_a_program_that_still_has_the_case_open_writes_nothing(case: Case) -> None:
    api.delete_case("rich", actor="gui")
    for write in (
        lambda: case.store.upsert_entity(Entity("keyword", "late")),
        lambda: case.store.start_run("r", "cli", "x", "keyword:x", "passive", []),
        lambda: case.audit_event("cli", "x", {}),
    ):
        with pytest.raises(sqlite3.Error):
            write()
    assert list(api.cases_root().iterdir()) == []


def test_delete_waits_for_a_writer_and_then_says_so(case: Case, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("osint_os.core.store.BUSY_TIMEOUT", 0.05)
    with case.store.tx(), pytest.raises(api.CaseBusy):
        api.delete_case("rich", actor="cli")
    assert [p.name for p in api.cases_root().iterdir()] == ["rich"]
    assert case.verify_audit()[0]


def test_a_damaged_case_can_be_deleted(case: Case) -> None:
    case.close()
    (case.path / "case.db").write_bytes(b"rubbish" * 100)
    api.delete_case("rich", actor="cli")
    assert not case.path.exists()


def test_the_rest_of_a_killed_deletion_goes(case: Case) -> None:
    root = api.cases_root()
    old, fresh = root / ".deleted-old", root / ".deleted-new"
    for p in (old, fresh):
        (p / "case" / "evidence").mkdir(parents=True)
    os.utime(old, (time.time() - 100,) * 2)
    (root / ".deleted-link").symlink_to(case.path)
    api.list_cases()
    assert not old.exists() and fresh.exists() and (case.path / "case.db").exists()


def test_the_automatic_check_and_a_deleted_case(case: Case) -> None:
    names, problems = [*case_names(api.cases_root()), "gone"], []
    total = asyncio.run(
        run_due(api.cases_root(), names, on_event=lambda *_: None, on_problem=problems.append)
    )
    assert problems == [] and total["failed"] == 0


def test_cli(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["case", "new", "c1"]) == 0
    with api.open_case("c1") as c:
        c.store.upsert_entity(Entity("domain", "a.example"))
    assert cli.main(["item", "remove", "domain:a.example"]) == 3  # nobody to ask
    assert cli.main(["item", "remove", "domain:a.example", "--yes", "--json"]) == 0
    assert '"wiped": true' in capsys.readouterr().out
    assert cli.main(["item", "remove", "domain:a.example", "--yes"]) == 2
    assert cli.main(["case", "delete", "c1"]) == 3
    with pytest.raises(SystemExit) as e:
        cli.main(["case", "delete"])  # never the current case by itself
    assert e.value.code == 1
    assert cli.main(["case", "delete", "c1", "--yes"]) == 0
    assert not cli._current_file().exists() and list(api.cases_root().iterdir()) == []
    assert cli.main(["case", "delete", "c1", "--yes"]) == 2


@pytest.mark.parametrize("fmt", ["html", "csv", "stix", "archive"])
def test_a_deleted_case_does_not_come_back_with_a_report(case: Case, fmt: str, monkeypatch) -> None:
    """The case is deleted while its report or export is ready to be written."""
    from osint_os.core import export, export_formats, report

    path = case.path
    real = fsutil.ensure_parent_dir

    def late(where: Path, **kw: Path) -> Path:
        removal.delete_case(path.parent, case.name, "gui")
        return real(where, **kw)

    monkeypatch.setattr(fsutil, "ensure_parent_dir", late)
    monkeypatch.setattr(export, "ensure_parent_dir", late)
    with pytest.raises(OSError):
        if fmt == "html":
            report.write_report(case, fmt, None)
        elif fmt == "archive":
            export.export_case(case, path / "exports" / "x.tar.zst")
        else:
            export_formats.export_data(case, fmt, path / "exports" / f"x.{fmt}")
    assert not path.exists()
