"""E4: an archive from someone else is hostile input."""
# ruff: noqa: E501 - tables of attacks
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from osint_os import api, cli
from osint_os.core import audit, importer, schema
from osint_os.core.case import Case
from osint_os.core.entities import Entity, Evidence, Relation
from osint_os.core.findings import describe
from osint_os.core.importer import ImportRefused

pytestmark = pytest.mark.skipif(shutil.which("zstd") is None, reason="zstd binary missing")
Files = dict[str, bytes]


def zstd(data: bytes) -> bytes:
    return subprocess.run(["zstd", "-qc"], input=data, capture_output=True, check=True).stdout


def member(name: str, data: bytes = b"", type_: bytes = tarfile.REGTYPE, **kw: Any) -> bytes:
    ti = tarfile.TarInfo(name)
    ti.type, ti.size = type_, len(data)
    for k, v in kw.items():
        setattr(ti, k, v)
    return ti.tobuf(tarfile.PAX_FORMAT) + data + b"\0" * (-len(data) % 512)


def manifest(files: Files, case: str = "src") -> bytes:
    return json.dumps({"case": case, "engine": "osint-os 0.6.0", "created": 1.0, "algorithm": "sha256",
                       "files": {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}}).encode()


END = b"\0" * 1024


def pack(out: Path, files: Files, *, man: bytes | None = None, extra: bytes = b"", top: str = "src",
         tail: bytes = END) -> Path:
    body = member(f"{top}/MANIFEST.json", manifest(files) if man is None else man)
    body += b"".join(member(f"{top}/{k}", v) for k, v in files.items())
    out.unlink(missing_ok=True)
    out.write_bytes(zstd(body + extra + tail))
    return out


def unpack(path: Path) -> Files:
    raw = subprocess.run(["zstd", "-dc", str(path)], capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        return {m.name.partition("/")[2]: tar.extractfile(m).read()             # type: ignore[union-attr]
                for m in tar if not m.name.endswith("/MANIFEST.json")}


def fill(c: Case) -> None:
    """A case with every kind of row."""
    s = c.store
    c.update_settings(title="사건 하나", description="d", scope=["example.com"], allow_external_llm=True,
                      ai_web=True, ai_images=True)
    added = c.path / "files" / "사진 1.txt"
    added.parent.mkdir()
    added.write_bytes(b"added file")
    added.chmod(0o600)
    sha_file = hashlib.sha256(b"added file").hexdigest()
    s.upsert_entity(Entity("file", added.name, attrs={"path": str(added), "sha256": sha_file,
                                                      "disposable": False}, trust="analyst", sources=["input"]))
    s.upsert_entity(Entity("file", "other.txt", attrs={"path": "/etc/passwd", "sha256": "0" * 64}))
    dom = Entity("domain", "example.com", attrs={"list": [1, {"a": "b"}], "n": 1.5}, tags=["t"], sources=["x"])
    geo, mail = Entity("geo", "37.5,127.0"), Entity("email", "a@example.com", attrs={"disposable": True})
    long = Entity("keyword", "k" * 400)
    for e in (dom, geo, mail, long):
        s.upsert_entity(e)
    s.upsert_relation(Relation(dom.id, geo.id, "located_at", "x", {"evidence": "e"}))
    sha, size = c.files.put(b"<script>evidence</script>")
    s.add_evidence(Evidence(sha, "test.m", "https://e.org/", "text/html", size, entity_ids=[dom.id]))
    s.start_run("run1", "cli", f"{added}", f"file:{added.name}", "passive", ["test.m"])
    s.finish_run("run1", "partial", {"modules": 1, "errors": 1, "results": [
        {"module": "test.m", "code": "", "outcome": "found", "notes": [
            {"level": "info", "message": "m", "code": ""}]}]})
    s.audit_append("cli", "module.error", {"run_id": "run1", "module": "test.m", "message": "no", "code": "error"})
    s.start_run("run2", "cli", "example.com", dom.id, "passive", [])
    c.add_note(dom.id, "a note\nwith two lines", "cli")
    done = c.create_approval(actor="mcp:x", tool="request_active", args={"a": 1})
    c.resolve_approval(done["id"], True, "cli")
    c.create_approval(actor="mcp:x", tool="request_active", args={"a": 2})
    f = next(f for f in c.findings() if f["kind"] == "disposable_email")
    c.set_finding_status(f["id"], "confirmed", "cli")
    c.report("html")
    with s.tx() as t:
        t.execute("INSERT INTO watches VALUES (7,?,'[\"test.m\"]','daily',5,6,'run1','[]',1,3)", (dom.id,))
        t.execute("INSERT INTO watch_modules VALUES (7,'test.m','[\"dns.txt\"]',1,2)")
        t.execute("INSERT INTO watch_items VALUES (7,'test.m',?,'{\"a\": [1]}',0)", (dom.id,))
        t.execute("INSERT INTO watch_items VALUES (7,'test.m','a\tlinks_to\tb','{}',1)")
        t.execute("INSERT INTO changes VALUES (3,9,?,'run1',7,'test.m','changed',?,'a','1','[2]')",
                  (dom.id, dom.id))


@pytest.fixture(scope="module")
def good(tmp_path_factory: pytest.TempPathFactory) -> Files:
    base = tmp_path_factory.mktemp("good")
    with Case.create(base / "cases", "src") as c:
        fill(c)
        return unpack(c.export(base / "a.tar.zst"))


def edit_db(files: Files, tmp: Path, fn: Callable[[sqlite3.Connection], Any]) -> Files:
    p = tmp / "edit.db"
    p.unlink(missing_ok=True)
    p.write_bytes(files["case.db"])
    conn = sqlite3.connect(p, isolation_level=None)
    conn.execute("PRAGMA journal_mode=DELETE")
    fn(conn)
    conn.close()
    return {**files, "case.db": p.read_bytes()}


def refused(path: Path, *codes: str, name: str = "imp") -> ImportRefused:
    """The archive is refused with one of ``codes`` and nothing at all is left behind."""
    with pytest.raises(ImportRefused) as e:
        api.import_case(path, name=name, actor="cli")
    assert e.value.code in codes, f"{e.value.code}: {e.value}"
    root = api.cases_root()
    assert not root.exists() or list(root.iterdir()) == []
    return e.value


# ------------------------------------------------------------------------------- the good way
def strip(rows: list[dict[str, Any]], *keys: str) -> list[dict[str, Any]]:
    return [{k: v for k, v in r.items() if k not in keys} for r in rows]


def test_round_trip(tmp_path: Path) -> None:
    with Case.create(tmp_path / "other", "src") as a:
        fill(a)
        out = a.export(tmp_path / "a.tar.zst")
        before = len(a.audit(limit=9999)) - 1       # case.export is written after the snapshot
        with api.import_case(out, name="copy", actor="cli") as b:
            ea, eb = a.entities(), b.entities()
            for x in (*ea, *eb):
                x["attrs"].pop("path", None)
                x["attrs"].pop("checked_here", None)
                x["attrs"].pop("from_sender", None)
                x.pop("trust")
            assert ea == eb and len(eb) == 6
            assert a.relations() == b.relations() and len(b.relations()) == 1
            assert len(b.evidence()) == 1 and [{**ev, "note": f"imported:{ev['note']}"} for ev in a.evidence()] \
                == b.evidence()
            assert strip(a.store.notes(), "actor") == strip(b.store.notes(), "actor")
            assert [n["actor"] for n in b.store.notes()] == ["imported:cli"]        # not written here
            got = b.settings["imported"]
            assert got.pop("at") > 0 and a.settings["imported"] is None
            assert got == {"sha256": hashlib.sha256(out.read_bytes()).hexdigest(), "missing_evidence": 0}
            state = [{f["id"]: f["status"] for f in c.findings()} for c in (a, b)]
            assert state[0].items() <= state[1].items() and "confirmed" in state[1].values()
            rows = b.audit(limit=9999)
            assert rows[:-1] == a.audit(limit=9999)[:before] and b.verify_audit()[0]
            assert rows[-1]["action"] == "case.import" and rows[-1]["params"]["from_case"] == "src"
            assert b.verify_evidence() == []
            assert strip(b.store.runs()[:1], "input") == strip(a.store.runs()[:1], "input")
            assert b.changes() == a.changes() and len(b.changes()) == 1
            wa, wb = a.watches(), b.watches()
            assert wa[0].pop("every") == "daily" and wb[0].pop("every") == "manual" and wa == wb
            for t in ("watch_modules", "watch_items"):
                assert [tuple(r) for r in a.store._q(f"SELECT * FROM {t}")] == [
                    tuple(r) for r in b.store._q(f"SELECT * FROM {t}")]
            assert b.settings["title"] == "사건 하나" and b.settings["created"] == a.settings["created"]
            with api.import_case(b.export(tmp_path / "b.tar.zst"), name="third", actor="cli") as c:
                assert [n["actor"] for n in c.store.notes()] == ["imported:cli"]
                assert c.evidence() == b.evidence()                             # marked once
                assert c.settings["imported"]["sha256"] != got["sha256"]


def test_what_is_not_taken_over(tmp_path: Path, good: Files) -> None:
    with api.import_case(pack(tmp_path / "a", good), actor="gui") as c:
        assert c.name == "src"
        assert c.settings["allow_external_llm"] is False and c.settings["scope"] == []
        assert c.settings["ai_web"] is False and c.settings["ai_images"] is False
        assert c.approvals() == []                  # an old approval would open a door here
        assert {e["trust"] for e in c.entities()} == {"untrusted"}     # "analyst" lets an AI send the name out
        # a path of the other computer would make a module read a file of this one
        mine, other = c.entity("file:사진 1.txt"), c.entity("file:other.txt")
        assert mine and mine["attrs"]["path"] == str(c.path / "files" / "사진 1.txt")
        assert other and "path" not in other["attrs"]
        runs = {r["id"]: r for r in c.store.runs()}
        assert runs["run1"]["input"] == "사진 1.txt" and runs["run2"]["status"] == "interrupted"
        assert list((c.path / "reports").iterdir()) == []       # a report is a web page: made again here
        for p in c.path.rglob("*"):
            assert p.stat().st_mode & 0o777 == (0o700 if p.is_dir() else 0o600), p


def test_id_of_a_removed_watch_is_not_used_again(tmp_path: Path, good: Files) -> None:
    with api.import_case(pack(tmp_path / "a", good), actor="cli") as c, c.store.tx() as t:
        assert t.execute("INSERT INTO watches(entity_id, modules_json, every, created) VALUES"
                         " ('domain:example.com', '[]', 'manual', 1)").lastrowid == 10


def test_v1_archive(tmp_path: Path, good: Files) -> None:
    db = tmp_path / "v1.db"
    conn = sqlite3.connect(db, isolation_level=None)
    now = [*schema.MIGRATIONS]
    schema.MIGRATIONS[:] = now[:1]
    try:
        schema.migrate(conn)
        conn.execute("INSERT INTO entities VALUES ('domain:e.org','domain','e.org','{}','[]','[]',1,2,'analyst')")
        audit.append(conn, "cli", "case.create", {"name": "old"})
    finally:
        schema.MIGRATIONS[:] = now
        conn.close()
    with api.import_case(pack(tmp_path / "a", {"case.db": db.read_bytes()}), name="old", actor="cli") as c:
        assert [e["id"] for e in c.entities()] == ["domain:e.org"] and c.verify_audit()[0]
        assert schema.schema_version(c.store._conn) == len(now)


def test_existing_case_is_never_overwritten(tmp_path: Path, good: Files) -> None:
    a = pack(tmp_path / "a", good)
    api.create_case("src", description="mine").close()
    root = api.cases_root()
    (root / "empty").mkdir()
    (root / "link").symlink_to(tmp_path / "nowhere")
    for name in ("src", "empty", "link"):
        with pytest.raises(FileExistsError, match="--name"):
            api.import_case(a, name=name, actor="cli")
        with pytest.raises(ImportRefused):          # what is wrong with the archive is said first
            api.import_case(pack(tmp_path / "bad", {}), name=name, actor="cli")
    assert sorted(p.name for p in root.iterdir()) == ["empty", "link", "src"]
    for want in ("src-2", "src-3"):                 # nobody asked for a name: the next free one
        with api.import_case(a, actor="cli") as c:
            assert c.name == want and c.entity("file:사진 1.txt")["attrs"]["path"].startswith(str(c.path))
    with api.open_case("src") as c:
        assert c.settings["description"] == "mine"


def test_free_name_fits(tmp_path: Path) -> None:
    long = "a" * 64
    (tmp_path / long).mkdir()
    (tmp_path / ("a" * 62 + "-2")).mkdir()
    assert importer._free_name(tmp_path, long) == "a" * 62 + "-3"


def test_missing_evidence_is_counted(tmp_path: Path, good: Files) -> None:
    files = {k: v for k, v in good.items() if not k.startswith("evidence/")}
    with api.import_case(pack(tmp_path / "a", files), actor="cli") as c:
        assert c.settings["imported"]["missing_evidence"] == 1
        assert c.audit()[-1]["params"]["missing_evidence"] == 1


def attrs(value: str) -> Callable[[sqlite3.Connection], Any]:
    return lambda c: c.execute("UPDATE entities SET attrs_json=? WHERE type='domain'", (value,))


def test_elements_are_counted_before_parsing(tmp_path: Path, good: Files,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    n = importer.MAX_ELEMENTS
    monkeypatch.setattr(importer, "_parse_json", lambda *a, real=importer._parse_json: (
        real(*a) if len(a[0]) < n else pytest.fail("parsed before it was counted")))
    for bad in ('{"a":[' + ",".join(["{}"] * n) + "]}", '{"a":"' + "\\\"" * n + '", "b":[' + "0," * n + "0]}"):
        refused(pack(tmp_path / "a", edit_db(good, tmp_path, attrs(bad))), "too_large")
    monkeypatch.undo()
    monkeypatch.setenv("OSINT_CASES_DIR", str(tmp_path / "cases"))
    text = json.dumps({"ocr_text": "[a], {b}, \\ \" " * n})         # a long text is one element
    with api.import_case(pack(tmp_path / "a", edit_db(good, tmp_path, attrs(text))), actor="cli") as c:
        assert len(c.entity("domain:example.com")["attrs"]["ocr_text"]) > n


def test_counting_an_open_string_is_linear() -> None:
    start = time.monotonic()
    with pytest.raises(ImportRefused):
        importer._elements("," * 200_000 + '"' + '\\"' * 900_000, 100_000)
    assert time.monotonic() - start < 2


def test_limits_have_room_for_an_honest_large_case() -> None:
    """Measured with 50,000 entities and 69,000 relations as our modules write them: 99 MB and 3.7 million."""
    assert importer.MAX_DB > 105 << 20 and importer.MAX_WEIGHT > 4_000_000


def test_weight_of_the_whole_case(tmp_path: Path, good: Files, monkeypatch: pytest.MonkeyPatch) -> None:
    a = pack(tmp_path / "a", edit_db(good, tmp_path, attrs('{"a":[' + "0," * 5000 + "0]}")))
    monkeypatch.setattr(importer, "MAX_WEIGHT", 5000)
    refused(a, "too_large")
    bad = importer.problem(a)       # the warning after an export knows the same limits
    assert bad is not None and bad["code"] == "too_large"
    monkeypatch.setattr(importer, "MAX_WEIGHT", 6000)
    assert importer.problem(a) is None


def test_pages_are_tried_in_parts(tmp_path: Path, good: Files, monkeypatch: pytest.MonkeyPatch) -> None:
    from osint_os.core import report
    monkeypatch.setattr(importer, "PART_ROWS", 2)
    seen: list[dict[str, Any]] = []

    def look(case: Case, fmt: str, real: Any = report.render, **kw: Any) -> bytes:
        seen.append(json.loads(real(case, "json")))
        return real(case, fmt, **kw)
    monkeypatch.setattr(report, "render", look)
    api.import_case(pack(tmp_path / "a", good), actor="cli").close()
    shown = [[e["id"] for es in d["entities_by_type"].values() for e in es] for d in seen]
    assert max(map(len, shown)) == 2 and len({i for s in shown for i in s}) == 6
    assert any(d["relations"] and len(ids) == 2 for d, ids in zip(seen, shown, strict=True))
    assert any(d["evidence"] and d["evidence"][0]["entity_ids"] for d in seen)
    assert any(d["notes"] for d in seen) and any(d["timeline"] for d in seen)
    monkeypatch.setattr(importer, "CHECK_SECONDS", -1)
    shutil.rmtree(api.cases_root())
    refused(pack(tmp_path / "a", good), "too_large")


def test_cli(tmp_path: Path, good: Files, capsys: pytest.CaptureFixture[str]) -> None:
    a = pack(tmp_path / "a", good)
    assert cli.main(["case", "import", str(a), "--name", "two"]) == 0
    assert "two" in capsys.readouterr().out
    assert cli.main(["case", "import", str(a), "--name", "two"]) == 1
    capsys.readouterr()
    assert cli.main(["case", "import", str(tmp_path / "none")]) == 2
    assert capsys.readouterr().err == f"osint: no such file: {tmp_path / 'none'}\n"
    pack(tmp_path / "b", {k: v for k, v in good.items() if not k.startswith("evidence/")})
    assert cli.main(["case", "import", str(tmp_path / "b"), "--name", "part"]) == 0
    assert "1 evidence file(s)" in capsys.readouterr().err
    assert cli.main(["show", "domain:example.com", "--case", "part"]) == 0
    assert "note (cli, from the sender of the archive)" in capsys.readouterr().out
    pack(tmp_path / "c", good, extra=member("src/evil", b"x"))
    assert cli.main(["case", "import", str(tmp_path / "c")]) == 1
    assert "never writes; do not trust it" in capsys.readouterr().err
    a.write_bytes(b"no archive")
    assert cli.main(["case", "import", str(a), "--name", "x"]) == 1
    with pytest.raises(SystemExit):
        cli.main(["case", "import"])


# ------------------------------------------------------------------------------- the container
@pytest.mark.parametrize("name", [
    "src/../../evil", "/etc/evil", "src/evidence/../../evil", "src//evil", "src/./evil", "src/files/../evil",
    "other/files/x", "src/files/a\\..\\b", "src/files/a\u202egpj.exe", "src/files/a\u200b", "src/files/a\nb",
    "src/files/" + "x" * 256, "src/files/.hidden", "src/files/a/b", "src/evil", "src/exports/x", "src/case.db-wal",
    "src/evidence/aa/x", "src/evidence/" + "a" * 64, "src/evidence/bb/" + "a" * 64, "src/files/", "src", ""])
def test_bad_names(tmp_path: Path, good: Files, name: str) -> None:
    data = b"evil"
    rel = name.partition("/")[2]
    man = manifest({**good, rel: data, name: data})
    refused(pack(tmp_path / "a", good, man=man, extra=member(name, data)), "bad_name", "manifest")
    # and when it hides behind a harmless manifest
    refused(pack(tmp_path / "a", good, extra=member(name, data)), "bad_name", "manifest")
    assert not (tmp_path / "evil").exists()


@pytest.mark.parametrize("type_", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE,
                                   tarfile.FIFOTYPE, tarfile.DIRTYPE, tarfile.CONTTYPE, tarfile.GNUTYPE_SPARSE,
                                   tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XGLTYPE, b"Z"])
def test_only_regular_files(tmp_path: Path, good: Files, type_: bytes) -> None:
    man = manifest({**good, "files/x": b""})
    ti = tarfile.TarInfo("src/files/x")
    ti.type, ti.linkname = type_, "/etc/passwd"
    refused(pack(tmp_path / "a", good, man=man, extra=ti.tobuf(tarfile.GNU_FORMAT)), "bad_member")


@pytest.mark.parametrize("records", [
    {"GNU.sparse.major": "1", "GNU.sparse.minor": "0"}, {"size": "9999999999"}, {"linkpath": "/etc/passwd"},
    {"path": "src/../../evil"}, {"path": "/evil"}, {"hdrcharset": "BINARY"}])
def test_pax_records(tmp_path: Path, good: Files, records: dict[str, str]) -> None:
    man = manifest({**good, "files/x": b"x"})
    ti = tarfile.TarInfo("src/files/x")
    ti.size = 1
    raw = ti._create_pax_generic_header(records, tarfile.XHDTYPE, "utf-8")      # type: ignore[attr-defined]
    refused(pack(tmp_path / "a", good, man=man, extra=raw + member("src/files/x", b"x")), "bad_name", "bad_member")


@pytest.mark.parametrize("body", [b"5 a=\n", b"99 path=x\n", b"path", b"-1 path=x\n", b"0 path=x\n",
                                  b"9" * 400 + b" path=x\n", b"11 path=\xff\xfe\n", b""])
def test_broken_pax_header(tmp_path: Path, good: Files, body: bytes) -> None:
    man = manifest({**good, "files/x": b"x"})
    refused(pack(tmp_path / "a", good, man=man,
                 extra=member("p", body, tarfile.XHDTYPE) + member("src/files/x", b"y")),
            "bad_member", "bad_name", "manifest")


def test_huge_pax_header_is_not_read(tmp_path: Path, good: Files) -> None:
    ti = tarfile.TarInfo("p")
    ti.type, ti.size = tarfile.XHDTYPE, 1 << 33
    refused(pack(tmp_path / "a", good, extra=ti.tobuf(tarfile.GNU_FORMAT)), "bad_member")


@pytest.mark.parametrize("size", [1 << 40, (1 << 63), -512])
def test_lying_sizes(tmp_path: Path, good: Files, size: int) -> None:
    ti = tarfile.TarInfo("src/files/x")
    head = bytearray(ti.tobuf(tarfile.GNU_FORMAT))
    head[124:136] = (b"\xff" if size < 0 else b"\x80") + size.to_bytes(11, "big", signed=True)
    head[148:156] = b" " * 8
    head[148:156] = b"%06o\0 " % sum(head)
    refused(pack(tmp_path / "a", good, man=manifest({**good, "files/x": b"x"}), extra=bytes(head)),
            "too_large", "bad_member")


def test_duplicates(tmp_path: Path, good: Files) -> None:
    refused(pack(tmp_path / "a", good, extra=member("src/case.db", good["case.db"])), "manifest")
    refused(pack(tmp_path / "a", good, extra=member("src/MANIFEST.json", b"{}")), "manifest", "bad_name")


def test_manifest_that_lies(tmp_path: Path, good: Files) -> None:
    refused(pack(tmp_path / "a", good, extra=member("src/files/new.txt", b"x")), "manifest")          # not listed
    refused(pack(tmp_path / "a", good, man=manifest({**good, "files/gone": b"x"})), "manifest")       # listed only
    refused(pack(tmp_path / "a", good, man=manifest({**good, "files/사진 1.txt": b"x"})), "hash")
    ev = next(k for k in good if k.startswith("evidence/"))
    changed = {**good, ev: b"forged"}           # the manifest agrees, the name does not
    refused(pack(tmp_path / "a", changed), "hash")
    no_db = {k: v for k, v in good.items() if k != "case.db"}
    refused(pack(tmp_path / "a", no_db), "manifest")
    refused(pack(tmp_path / "a", good, top="else"), "manifest")


@pytest.mark.parametrize("man", [
    b"", b"{", b"[]", b"null", b"{}", b"[" * 100_000, b"\xff\xfe", b'{"files": []}',
    b'{"case":"src","files":{"case.db":1}}', b'{"case":"src","files":{"case.db":"zz"}}',
    b'{"case":"../x","files":{"case.db":"' + b"0" * 64 + b'"}}', b'{"case":5,"files":{"case.db":"' + b"0" * 64 + b'"}}',
    b'{"case":"src","files":{"case.db":"' + b"0" * 64 + b'","case.db":"' + b"1" * 64 + b'"}}'])
def test_broken_manifest(tmp_path: Path, good: Files, man: bytes) -> None:
    refused(pack(tmp_path / "a", good, man=man), "manifest")


def test_manifest_must_come_first(tmp_path: Path, good: Files) -> None:
    a = tmp_path / "a"
    a.write_bytes(zstd(member("src/case.db", good["case.db"]) + member("src/MANIFEST.json", manifest(good)) + END))
    refused(a, "manifest")


def test_too_many_files(tmp_path: Path, good: Files, monkeypatch: pytest.MonkeyPatch) -> None:
    many = {**good, **{f"files/{i}": b"" for i in range(3000)}}
    a = pack(tmp_path / "a", many)
    with api.import_case(a, name="ok", actor="cli") as c:
        assert len(list((c.path / "files").iterdir())) == 3001
    shutil.rmtree(api.cases_root())
    monkeypatch.setattr(importer, "MAX_FILES", 2000)
    refused(a, "too_large")


# ------------------------------------------------------------------------------- compression
def peak_disk(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Bytes that came out of the decompressor."""
    seen = [0]
    real = importer._Stream._pull

    def pull(self: Any, n: int) -> bytes:
        data = real(self, n)
        seen[0] += len(data)
        return data

    monkeypatch.setattr(importer._Stream, "_pull", pull)
    return seen


def test_decompression_bomb_stops_while_streaming(tmp_path: Path, good: Files,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(importer, "RATIO_FREE", 4 << 20)
    seen = peak_disk(monkeypatch)
    files = {**good, "files/zero": b"\0" * (300 << 20)}
    a = pack(tmp_path / "a", files)
    assert a.stat().st_size < 1 << 20
    refused(a, "too_large")
    assert seen[0] < 250 * a.stat().st_size + (6 << 20)
    # the same hidden behind the end of the tar, where nobody asks for a size
    a = pack(tmp_path / "a", good, tail=END + b"\0" * (300 << 20))
    seen[0] = 0
    refused(a, "too_large")
    assert seen[0] < 250 * a.stat().st_size + (6 << 20)


def test_total_size_and_disk_space(tmp_path: Path, good: Files, monkeypatch: pytest.MonkeyPatch) -> None:
    a = pack(tmp_path / "a", {**good, "files/r": os.urandom(2 << 20)})
    monkeypatch.setattr(importer, "MAX_TOTAL", 1 << 20)
    refused(a, "too_large")
    monkeypatch.undo()
    monkeypatch.setenv("OSINT_CASES_DIR", str(tmp_path / "cases"))
    monkeypatch.setattr(importer, "MAX_FILE", 1 << 20)
    refused(a, "too_large")
    monkeypatch.setattr(importer, "MAX_FILE", 1 << 30)
    monkeypatch.setattr(importer.shutil, "disk_usage", lambda p: shutil._ntuple_diskusage(1, 1, 1000))
    refused(a, "no_space")


def test_damaged_container(tmp_path: Path, good: Files) -> None:
    a = pack(tmp_path / "a", good)
    raw = a.read_bytes()
    for bad in (b"", b"x", b"PK\x03\x04" + b"0" * 100, raw[:-20], raw[: len(raw) // 2], raw + b"garbage",
                raw[:200] + b"\0" * 50 + raw[250:]):
        a.write_bytes(bad)
        refused(a, "not_an_archive", "damaged", "hash", "manifest", "bad_member")
    refused(pack(tmp_path / "a", good, tail=b"\0" * 1024 + b"more"), "bad_member")
    refused(pack(tmp_path / "a", good, tail=b""), "damaged")
    head = bytearray(member("src/files/x", b"x"))
    head[150] ^= 1
    refused(pack(tmp_path / "a", good, extra=bytes(head)), "bad_member")


def test_not_a_regular_file(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "fifo")
    refused(tmp_path / "fifo", "not_an_archive")        # and does not hang
    refused(tmp_path, "not_an_archive")
    with pytest.raises(FileNotFoundError):
        api.import_case(tmp_path / "none", actor="cli")


# ------------------------------------------------------------------------------- the database
SCHEMA_ATTACKS = {
    "trigger": "CREATE TRIGGER t AFTER INSERT ON notes BEGIN DELETE FROM entities; END",
    "view": "CREATE VIEW v AS SELECT 1",
    "table": "CREATE TABLE more (x)",
    "index": "CREATE INDEX i ON notes(abs(id))",
    "column": "ALTER TABLE notes ADD COLUMN y TEXT",
    "generated": "ALTER TABLE notes ADD COLUMN y TEXT GENERATED ALWAYS AS (text || 'x') VIRTUAL",
    "virtual": "CREATE VIRTUAL TABLE f USING fts5(x)",
    "no table": "DROP TABLE notes",
}


@pytest.mark.parametrize("sql", SCHEMA_ATTACKS.values(), ids=SCHEMA_ATTACKS.keys())
def test_foreign_schema(tmp_path: Path, good: Files, sql: str) -> None:
    refused(pack(tmp_path / "a", edit_db(good, tmp_path, lambda c: c.execute(sql))), "schema")


@pytest.mark.parametrize("sql", [
    "CREATE VIEW entities AS SELECT 'domain:a.b' id, 'domain' type",
    "CREATE TABLE entities (id TEXT PRIMARY KEY, type, value, attrs_json, sources_json, tags_json, first_seen,"
    " last_seen, trust AS (upper(value)))"])
def test_table_replaced_by_something_else(tmp_path: Path, good: Files, sql: str) -> None:
    def change(c: sqlite3.Connection) -> None:
        c.execute("PRAGMA foreign_keys=OFF")
        c.execute("DROP TABLE entities")
        c.execute(sql)
    refused(pack(tmp_path / "a", edit_db(good, tmp_path, change)), "schema")


def test_newer_schema(tmp_path: Path, good: Files) -> None:
    def change(c: sqlite3.Connection) -> None:
        c.execute("INSERT INTO schema_migrations VALUES (99, 1)")
        c.execute("CREATE TABLE from_the_future (x)")
    refused(pack(tmp_path / "a", edit_db(good, tmp_path, change)), "newer")


def test_corrupt_database(tmp_path: Path, good: Files) -> None:
    db = good["case.db"]
    for bad in (b"", b"x" * 5000, db[:100], db[:4096], db[: len(db) // 2], db[:4096] + os.urandom(len(db) - 4096)):
        refused(pack(tmp_path / "a", {**good, "case.db": bad}), "damaged", "schema")
    # two tables that share one tree
    def share(c: sqlite3.Connection) -> None:
        c.execute("PRAGMA writable_schema=ON")
        c.execute("UPDATE sqlite_master SET rootpage = (SELECT rootpage FROM sqlite_master WHERE name = 'audit')"
                  " WHERE name = 'notes'")
    refused(pack(tmp_path / "a", edit_db(good, tmp_path, share)), "damaged", "schema")


def test_index_that_hides_rows(tmp_path: Path, good: Files) -> None:
    def hide(c: sqlite3.Connection) -> None:
        c.execute("PRAGMA writable_schema=ON")
        a, b = (c.execute("SELECT rootpage FROM sqlite_master WHERE name = ?", (n,)).fetchone()[0]
                for n in ("entities_type", "relations_dst"))
        c.execute("UPDATE sqlite_master SET rootpage = ? WHERE name = 'entities_type'", (b,))
        c.execute("UPDATE sqlite_master SET rootpage = ? WHERE name = 'relations_dst'", (a,))
    refused(pack(tmp_path / "a", edit_db(good, tmp_path, hide)), "damaged")


NEST = "[" * 200 + "]" * 200
ROW_ATTACKS = {
    "id of another value": "UPDATE entities SET value='evil.org' WHERE type='domain'",
    "id of another type": "UPDATE entities SET type='keyword' WHERE type='domain'",
    "unknown type": "INSERT INTO entities VALUES ('x:1','x','1','{}','[]','[]',1,1,'untrusted')",
    "value the contract refuses": "INSERT INTO entities VALUES ('ip:x','ip','x','{}','[]','[]',1,1,'untrusted')",
    "blob value": "UPDATE entities SET value=x'00ff' WHERE type='domain'",
    "text that is no UTF-8": "UPDATE entities SET tags_json=CAST(x'225c00ff22' AS TEXT)",
    "attrs is a list": "UPDATE entities SET attrs_json='[]'",
    "attrs is no json": "UPDATE entities SET attrs_json='{'",
    "attrs is a blob": "UPDATE entities SET attrs_json=x'7b7d'",
    "attrs too deep": f"UPDATE entities SET attrs_json='{{\"a\":{NEST}}}'",
    "attrs far too deep": "UPDATE entities SET attrs_json=replace(hex(zeroblob(50000)),'00','[')",
    "attrs too long": "UPDATE entities SET attrs_json='{\"a\":\"' || hex(zeroblob(1100000)) || '\"}'",
    "row beyond all limits": "UPDATE entities SET attrs_json='{\"a\":\"' || hex(zeroblob(20000000)) || '\"}'"
                             " WHERE type='domain'",
    "tags hold objects": "UPDATE entities SET tags_json='[{}]'",
    "sources is a dict": "UPDATE entities SET sources_json='{}'",
    "half a character": "UPDATE entities SET attrs_json='{\"a\":\"\\ud800\"}'",
    "time is text": "UPDATE entities SET first_seen='x'",
    "time is infinite": "UPDATE entities SET last_seen=9e999",
    "time far away": "UPDATE entities SET last_seen=1e300",
    "negative time": "UPDATE relations SET ts=-1",
    "relation id": "UPDATE relations SET id='x'",
    "relation kind": "UPDATE relations SET kind='owns'",
    "relation to nowhere": "UPDATE relations SET dst='domain:nowhere.org'",
    "evidence name": "UPDATE evidence SET sha256='../../x'",
    "evidence size": "UPDATE evidence SET size=5",
    "evidence negative size": "UPDATE evidence SET size=-1",
    "evidence type": "UPDATE evidence SET content_type=x'00'",
    "link to nothing": "INSERT INTO evidence_links VALUES ('" + "0" * 64 + "', 'domain:example.com')",
    "run level": "UPDATE runs SET level_max='root'",
    "run modules": "UPDATE runs SET modules_json='[[]]'",
    "run stats": "UPDATE runs SET stats_json='{\"results\":[1]}'",
    "run results": "UPDATE runs SET stats_json='{\"results\":[{\"module\":{}}]}'",
    "note without entity": "UPDATE notes SET entity_id='domain:nowhere.org'",
    "note too long": "UPDATE notes SET text=hex(zeroblob(60000))",
    "title with too much": "UPDATE settings SET value_json='\"' || hex(zeroblob(200)) || '\"' WHERE key='title'",
    "created is a list": "UPDATE settings SET value_json='[]' WHERE key='created'",
    "watch id at the end": "UPDATE watches SET id=9223372036854775807",
    "watch of nothing": "UPDATE watches SET entity_id='domain:nowhere.org'",
    "watch modules": "UPDATE watches SET modules_json='{}'",
    "watch not checked": "UPDATE watches SET not_checked_json='[1]'",
    "watch counter": "UPDATE watches SET checks=-1",
    "baseline item": "UPDATE watch_items SET item='a\tb' WHERE item NOT LIKE '%links_to%'",
    "baseline attrs": "UPDATE watch_items SET attrs_json='[]'",
    "change id at the end": "UPDATE changes SET id=9223372036854775807",
    "change is no json": "UPDATE changes SET new_json='x'",
    "note id at the end": "UPDATE notes SET id=9223372036854775807",
    "finding status": "UPDATE settings SET value_json='\"<b>\"' WHERE key LIKE 'finding:%'",
}


@pytest.mark.parametrize("sql", ROW_ATTACKS.values(), ids=ROW_ATTACKS.keys())
def test_rows_against_the_contract(tmp_path: Path, good: Files, sql: str) -> None:
    def change(c: sqlite3.Connection) -> None:
        c.execute("PRAGMA foreign_keys=OFF")
        assert c.execute(sql).rowcount > 0
    refused(pack(tmp_path / "a", edit_db(good, tmp_path, change)), "bad_data", "damaged")


def chain(c: sqlite3.Connection, fn: Callable[[list[dict[str, Any]]], None]) -> None:
    """Rewrite the audit log and close the chain again, as a forger would."""
    rows = [dict(zip(audit.FIELDS, r, strict=True))
            for r in c.execute(f"SELECT {', '.join(audit.FIELDS)} FROM audit ORDER BY seq")]
    fn(rows)
    triggers = c.execute("SELECT name, sql FROM sqlite_master WHERE type='trigger'").fetchall()
    for name, _ in triggers:
        c.execute(f"DROP TRIGGER {name}")
    c.execute("DELETE FROM audit")
    prev = audit.GENESIS
    for i, r in enumerate(rows, 1):
        r.update(seq=i, prev_hash=prev)
        r["hash"] = prev = audit.row_hash(r)
        c.execute("INSERT INTO audit VALUES (:seq,:ts,:actor,:action,:params_json,:result,:prev_hash,:hash)", r)
    for _, sql in triggers:
        c.execute(sql)


def test_audit_chain(tmp_path: Path, good: Files) -> None:
    def broken(sql: str) -> Callable[[sqlite3.Connection], None]:
        def change(c: sqlite3.Connection) -> None:
            triggers = c.execute("SELECT name, sql FROM sqlite_master WHERE type='trigger'").fetchall()
            for name, _ in triggers:
                c.execute(f"DROP TRIGGER {name}")
            c.execute(sql)
            for _, text in triggers:
                c.execute(text)
        return change
    for sql in ("UPDATE audit SET actor='gui' WHERE seq=2", "DELETE FROM audit WHERE seq=2", "DELETE FROM audit",
                "UPDATE audit SET prev_hash='x' WHERE seq=3", "UPDATE audit SET hash='x' WHERE seq=1"):
        refused(pack(tmp_path / "a", edit_db(good, tmp_path, broken(sql))), "audit")
    for params in ("[]", "{", '{"run_id": [], "module": {}}', "5"):
        def forge(rows: list[dict[str, Any]], params: str = params) -> None:
            next(r for r in rows if r["action"] == "module.error")["params_json"] = params
        refused(pack(tmp_path / "a", edit_db(good, tmp_path, lambda c, f=forge: chain(c, f))), "audit")
    # a chain that was closed again after the change is valid: it proves order, not the author
    with api.import_case(pack(tmp_path / "a", edit_db(good, tmp_path, lambda c: chain(c, lambda r: None))),
                         actor="cli") as c:
        assert c.verify_audit()[0]


def test_nan_and_hostile_shapes(tmp_path: Path, good: Files, monkeypatch: pytest.MonkeyPatch) -> None:
    """Odd attributes are data of the case; they may not break its pages."""
    odd = ('{"email": 5, "exif": [], "sanctions_check": {"not_checked": [5, {"reason": "missing"}], "lists": "x"},'
           ' "fields": {"name": []}, "n": NaN, "m": 1e999, "i": -Infinity}')
    a = pack(tmp_path / "a", edit_db(good, tmp_path, lambda c: c.execute("UPDATE entities SET attrs_json=?", (odd,))))
    with api.import_case(a, name="odd", actor="cli") as c:
        c.findings()
        attrs = c.entities()[0]["attrs"]
        assert attrs["n"] is None and attrs["m"] is None and attrs["i"] is None
    shutil.rmtree(c.path)
    # a shape that does break them is refused, not stored
    monkeypatch.setattr(Case, "findings", lambda self: 1 / 0)
    refused(a, "bad_data")


def test_direction_changing_title(tmp_path: Path, good: Files) -> None:
    files = edit_db(good, tmp_path, lambda c: c.execute(
        "UPDATE settings SET value_json=? WHERE key='title'", (json.dumps("a\u202egpj\x1b[31m"),)))
    with api.import_case(pack(tmp_path / "a", files), actor="cli") as c:
        assert c.settings["title"] == "agpj [31m"


def test_row_limits(tmp_path: Path, good: Files, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(importer, "MAX_ROWS", 3)
    refused(pack(tmp_path / "a", good), "too_large")
    monkeypatch.setattr(importer, "MAX_ROWS", 10_000)
    monkeypatch.setattr(importer, "MAX_DB", 4096)
    refused(pack(tmp_path / "a", good), "too_large")


# ------------------------------------------------------------------------------- interruption
@pytest.mark.parametrize("where", ["_unpack", "_copy_rows", "_check_usable"])
@pytest.mark.parametrize("exc", [KeyboardInterrupt, OSError(28, "No space left on device"), MemoryError])
def test_interrupted_import_leaves_nothing(tmp_path: Path, good: Files, where: str, exc: Any,
                                           monkeypatch: pytest.MonkeyPatch) -> None:
    a = pack(tmp_path / "a", good)
    real = getattr(importer, where)

    def stop(*args: Any, **kw: Any) -> None:
        real(*args, **kw)
        raise exc
    monkeypatch.setattr(importer, where, stop)
    with pytest.raises(exc if isinstance(exc, type) else type(exc)):
        api.import_case(a, actor="cli")
    assert list(api.cases_root().iterdir()) == []


def test_rest_of_a_killed_import_is_removed(tmp_path: Path, good: Files) -> None:
    root = api.cases_root()
    (root / ".import-dead" / "src").mkdir(parents=True)
    (root / ".import-new").mkdir()
    (tmp_path / "keep").mkdir()
    (root / ".import-link").symlink_to(tmp_path / "keep")
    old = time.time() - 120
    os.utime(root / ".import-dead", (old, old))
    api.import_case(pack(tmp_path / "a", good), actor="cli").close()
    assert sorted(p.name for p in root.iterdir()) == [".import-link", ".import-new", "src"]
    assert (tmp_path / "keep").is_dir()


# ------------------------------------------------------------------------------- can it come back?
def test_an_archive_is_tried_after_it_was_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(importer.tempfile, "tempdir", str(temp))
    with Case.create(api.cases_root(), "src") as c:
        fill(c)
        sha = c.evidence()[0]["sha256"]
        path = c.evidence_path(sha)
    before = sorted(p.name for p in api.cases_root().iterdir())

    def export(n: str) -> tuple[int, str, str]:
        rc = cli.main(["case", "export", "src", "-o", str(tmp_path / f"{n}.tar.zst")])
        cap = capsys.readouterr()
        assert cap.out.strip() == str(tmp_path / f"{n}.tar.zst") and (tmp_path / f"{n}.tar.zst").is_file()
        return rc, cap.out, cap.err

    rc, _, err = export("good")
    assert rc == 0 and err == ""
    with monkeypatch.context() as m:                # the limits of the import, not of the export
        m.setattr(importer, "MAX_ROWS", 2)
        rc, _, err = export("large")
        assert rc == 4 and "CANNOT be imported again" in err and "[too_large]" in err
    with monkeypatch.context() as m:
        m.setattr(importer.shutil, "disk_usage", lambda p: shutil._ntuple_diskusage(1, 1, 1000))
        rc, _, err = export("unsure")
        assert rc == 4 and "could not be checked" in err and "CANNOT" not in err
    path.chmod(0o600)
    path.write_bytes(b"changed")
    rc, _, err = export("bad")
    assert rc == 4 and "CANNOT be imported again" in err and sha in err and "osint case verify src" in err
    with pytest.raises(ImportRefused, match="SHA-256"):         # the warning is true
        api.import_case(tmp_path / "bad.tar.zst", name="again", actor="cli")
    assert cli.main(["case", "export", "src", "--format", "csv", "-o", str(tmp_path / "x.zip")]) == 0
    assert "WARNING" not in capsys.readouterr().err
    assert list(temp.iterdir()) == [] and sorted(p.name for p in api.cases_root().iterdir()) == before


def test_problem_has_the_code_of_the_import(tmp_path: Path, good: Files) -> None:
    assert importer.problem(pack(tmp_path / "a", good)) is None
    for name, files, code in (("b", {**good, "case.db": b"x" * 5000}, "damaged"), ("c", {}, "manifest")):
        bad = importer.problem(pack(tmp_path / name, files))
        assert bad is not None and bad["code"] == code
    assert importer.problem(tmp_path / "missing") == {
        "code": "unchecked", "message": f"[Errno 2] No such file or directory: '{tmp_path / 'missing'}'"}


# ------------------------------------------------------------------------------- memory
@pytest.mark.parametrize("fill", ["[" * 45 + "0" + "]" * 45, '{"a":1.5}'])
def test_memory_of_the_worst_case_that_is_accepted(tmp_path: Path, good: Files, fill: str) -> None:
    """3 MB in the database, two million elements: once 4 GB and more. Taken over with 1 GB of addresses."""
    each = importer.MAX_ELEMENTS // (sum(map(fill.count, ",[{")) + 1) - 10
    value = '{"a":[' + ",".join([fill] * each) + "]}"

    def change(c: sqlite3.Connection) -> None:
        c.executemany("INSERT INTO entities VALUES (?,'keyword',?,?,'[]','[]',1,1,'untrusted')",
                      [(f"keyword:k{i}", f"k{i}", value) for i in range(19)])
    a = pack(tmp_path / "a", edit_db(good, tmp_path, change))
    code = ("import resource, sys; resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30));"
            "from osint_os import api; api.import_case(sys.argv[1], name='big', actor='cli').close()")
    done = subprocess.run([sys.executable, "-c", code, str(a)], capture_output=True, text=True, timeout=300,
                          env={**os.environ, "OSINT_CASES_DIR": str(tmp_path / "cases")})
    assert done.returncode == 0, done.stderr[-2000:]
    assert (tmp_path / "cases" / "big" / "case.db").is_file()


def test_draft_of_the_report_and_guide_ticks_stay_with_the_sender(tmp_path: Path) -> None:
    from osint_os.core import report_options
    with api.create_case("mine", title="t") as c:
        c.save_report_draft({"author": "Sender", "summary": "their words", "mask": ["names"]})
        c.store.set_settings({"guides": {"photo-place": {"keep": {"done": True, "ts": 1.0}}}})
        archive = c.export(tmp_path / "a.tar.zst")
    with api.import_case(archive, name="theirs", actor="cli") as c:
        assert not {"report", "guides"} & c.store.settings().keys()
        assert c.report_draft() == report_options.default()
        last = c.audit()[-1]["params"]["not_taken_over"]
        assert {"report draft", "guide ticks"} <= set(last)


# ------------------------------------------------------------------ what the sender found (contract: checked_here)
def test_results_of_the_sender_are_marked_until_the_module_ran_here(tmp_path: Path) -> None:
    sig = {"result": "valid", "signer": "Example News", "checked_here": True}
    code = {"format": "QR", "kind": "url", "text": "https://example.org/"}
    with Case.create(tmp_path / "other", "src") as a:
        for name in ("a.jpg", "b.jpg"):
            a.store.upsert_entity(Entity("image", name, attrs={
                "c2pa": sig, "codes": [code], "code_count": 1, "dhash": "0123456789abcdef", "checked_here": True,
                "from_sender": []}))
        a.store.upsert_relation(Relation("image:a.jpg", "image:b.jpg", "links_to", "media.hashes",
                                         {"role": "looks_alike", "distance": 0, "checked_here": True}))
        a.store.upsert_entity(Entity("domain", "example.com", attrs={"n": 1}))
        out = a.export(tmp_path / "a.tar.zst")
    with api.import_case(out, name="copy", actor="cli") as b:
        got = b.entity("image:a.jpg")["attrs"]
        assert got["checked_here"] is False and got["c2pa"]["checked_here"] is False
        assert got["codes"] == [{**code, "checked_here": False}]
        assert got["from_sender"] == ["c2pa", "code_count", "codes", "dhash"]
        assert b.relations()[0]["attrs"]["checked_here"] is False
        assert "checked_here" not in b.entity("domain:example.com")["attrs"]
        said = [f for f in b.findings() if f["kind"] in ("signature_valid", "code", "looks_alike")]
        assert len(said) == 5 and all(f["params"]["checked_here"] is False for f in said)
        assert all("not checked here" in describe(f) and "여기서 확인하지 않음" in describe(f, "ko") for f in said)

        b.store.upsert_entity(Entity("image", "a.jpg", attrs={"codes": [code], "code_count": 1}))
        got = b.entity("image:a.jpg")["attrs"]
        assert got["codes"] == [code] and "checked_here" not in got        # its own result, once
        assert got["from_sender"] == ["c2pa", "dhash"] and got["c2pa"]["checked_here"] is False
        b.store.upsert_entity(Entity("image", "a.jpg", attrs={"c2pa": {"result": "altered"}, "dhash": None}))
        got = b.entity("image:a.jpg")["attrs"]
        assert got["c2pa"] == {"result": "altered"} and "from_sender" not in got
        kinds = {(f["kind"], f["params"].get("checked_here")) for f in b.findings()
                 if f["entity_id"] == "image:a.jpg" and f["kind"] != "looks_alike"}
        assert ("signature_altered", None) in kinds and ("code", None) in kinds
        assert "signature_valid" not in {k for k, _ in kinds}


def test_more_results_of_the_sender_are_marked(tmp_path: Path) -> None:
    """Place, hidden text, where a file was found; a signature belongs to files and pictures only."""
    forged = {"c2pa": {"result": "valid", "signer": "Example News"}, "source_url": "https://news.example/",
              "codes": [{"format": "QR", "kind": "text", "text": "forged"}], "title": "x"}
    with Case.create(tmp_path / "other", "src") as a:
        a.store.upsert_entity(Entity("url", "https://news.example/a", attrs=forged))
        a.store.upsert_entity(Entity("image", "p.jpg", attrs={"source_url": "https://news.example/x"}))
        a.store.upsert_entity(Entity("image", "h.jpg", attrs={"ocr_text": "a\u202eb"}))
        a.store.upsert_entity(Entity("image", "\u202egnp.jpg"))
        a.store.upsert_entity(Entity("geo", "37.5665,126.9780"))
        a.store.upsert_relation(Relation("image:p.jpg", "geo:37.566500,126.978000", "located_at", "media.exif"))
        assert not [f for f in a.findings() if f["kind"].startswith(("signature", "code"))]
        out = a.export(tmp_path / "a.tar.zst")
    with api.import_case(out, name="copy", actor="cli") as b:
        url = b.entity("url:https://news.example/a")["attrs"]
        assert url["from_sender"] == ["c2pa", "codes", "source_url"] and url["checked_here"] is False
        assert b.entity("image:p.jpg")["attrs"]["from_sender"] == ["source_url"]
        said = {(f["kind"], f["entity_id"]): f["params"].get("checked_here") for f in b.findings()}
        assert not [k for k, _ in said if k.startswith(("signature", "code"))]
        assert said["location", "geo:37.566500,126.978000"] is False
        assert said["hidden_text", "image:h.jpg"] is False
        assert [v for (k, i), v in said.items() if k == "hidden_text" and "gnp" in i] == [None]     # its own name
        b.store.upsert_relation(Relation("image:p.jpg", "geo:37.566500,126.978000", "located_at", "media.exif"))
        b.store.upsert_entity(Entity("image", "h.jpg", attrs={"ocr_text": "a\u202ec"}))
        said = {(f["kind"], f["entity_id"]): f["params"].get("checked_here") for f in b.findings()}
        assert said["location", "geo:37.566500,126.978000"] is None and said["hidden_text", "image:h.jpg"] is None


def audit_row(action: str, params: dict[str, Any]) -> Callable[[sqlite3.Connection], None]:
    return lambda c: chain(c, lambda rows: rows.append({
        **rows[-1], "action": action, "params_json": json.dumps(params), "result": "ok"}))


@pytest.mark.parametrize("action, params", [
    ("run.start", {"run_id": "run1", "net": ["x"]}), ("run.start", {"run_id": "run1", "net": "zzz"}),
    ("run.start", {"run_id": "run1", "net": None}), ("run.start", {"modules": [1]}),
    ("run.finish", {"errors": "1"}), ("module.finish", {"findings": 1.5}),
    ("watch.check", {"changes": "abc"}), ("watch.check", {"changes": [1]}), ("watch.check", {"changes": True}),
    ("watch.check", {"changes": -1}), ("watch.check", {"waiting": {}}), ("watch.check", {"run_id": 5}),
    ("watch.check", {"baseline": 5}), ("watch.check", {"baseline": "infra.dns"}),
    ("watch.check", {"not_checked": [{}]})])
def test_entries_of_runs_and_watches_have_their_types(tmp_path: Path, good: Files, action: str,
                                                      params: dict[str, Any]) -> None:
    files = edit_db(good, tmp_path, audit_row(action, params))
    refused(pack(tmp_path / "b.tar.zst", files), "bad_data", "audit")


def test_entries_of_our_own_are_taken(tmp_path: Path, good: Files) -> None:
    files = good
    for action, params in (
            ("run.start", {"run_id": "run1", "net": "tor", "modules": ["a"]}), ("run.start", {"run_id": "run1"}),
            ("watch.check", {"watch_id": 1, "run_id": "run1", "changes": 2, "baseline": ["a"], "waiting": 1,
                             "not_checked": ["a"], "left_out": 3, "old_changes_dropped": 1}),
            ("run.finish", {"modules": 1, "errors": 0}), ("watch.check", {"truncated": True, "preview": "{"})):
        files = edit_db(files, tmp_path, audit_row(action, params))
    with api.import_case(pack(tmp_path / "b.tar.zst", files), actor="cli") as c:
        assert c.watch_checks()["run1"] == {"changes": 2, "first": 1, "missed": 1, "waiting": 1}


@pytest.mark.parametrize("stats", ['{"changes": "x"}', '{"modules": 1.5}'])
def test_counts_of_a_run_are_numbers(tmp_path: Path, good: Files, stats: str) -> None:
    files = edit_db(good, tmp_path, lambda c: c.execute("UPDATE runs SET stats_json = ?", (stats,)))
    refused(pack(tmp_path / "b.tar.zst", files), "bad_data")


def test_a_case_that_0_8_0_took_over_can_still_be_shown(tmp_path: Path) -> None:
    with Case.create(tmp_path / "cases", "old") as c:
        c.store.start_run("r1", "cli", "x", None, "passive", [])        # type: ignore[arg-type]
        c.store.finish_run("r1", "ok", {})
        c.audit_event("cli", "run.start", {"run_id": "r1", "net": ["x"]})
        c.audit_event("cli", "watch.check", {"run_id": "r1", "changes": "abc", "baseline": 5, "waiting": [1]})
        assert c.watch_checks()["r1"]["changes"] == 0
        assert json.loads(c.report("json").read_text())["method"]["network"] == {"unknown": 1}
