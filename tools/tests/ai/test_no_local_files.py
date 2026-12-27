"""Review H-1: AI clients must not make the engine read local files (hash / EXIF) through
run_passive / request_active / pivot. The gateway and Case.run share one resolver."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from osint_os.ai.local_paths import hider
from osint_os.ai.policy import PolicyGateway
from osint_os.core.case import LocalFileDenied, resolve_input
from osint_os.core.entities import Entity, Evidence
from osint_os.core.errors import CaseUnavailable

from .conftest import unwrap


@pytest.fixture
def secret_file(tmp_path: Path) -> Path:
    f = tmp_path / "secret.jpg"
    f.write_bytes(b"\xff\xd8\xff top secret")
    return f


@pytest.mark.parametrize("form", ["{p}", "file:{p}", "/nonexistent/x.jpg", "~/x", "./x", "../x"])
async def test_run_passive_refuses_local_paths(make_gw, make_case, opener, secret_file, form) -> None:
    make_case("c1")
    res = await make_gw().call("mcp:claude", "run_passive",
                               {"case": "c1", "input": form.format(p=secret_file)})
    assert not res["ok"]
    assert "local file" in unwrap(res["error"])       # same answer whether the file exists or not
    with opener("c1") as c:
        assert c.store.runs() == [] and c.entities() == []
        assert c.evidence() == []


async def test_request_active_refuses_local_paths(make_gw, make_case, opener, secret_file) -> None:
    make_case("c1", scope=["example.com"])
    res = await make_gw(allow_direct=True).call(
        "mcp:claude", "request_active",
        {"case": "c1", "action": "run", "target": str(secret_file), "level": "direct", "reason": "x"})
    assert not res["ok"] and "local file" in unwrap(res["error"])
    with opener("c1") as c:
        assert c.approvals() == []


async def test_case_run_defaults_to_no_local_files(make_case, opener, secret_file) -> None:
    make_case("c1")
    with opener("c1") as c, pytest.raises(LocalFileDenied):
        async for _ in c.run(str(secret_file), actor="mcp:claude"):
            pass


async def test_ai_pivot_never_passes_local_path(make_case, opener, secret_file, monkeypatch) -> None:
    make_case("c1")
    seen: list[Entity] = []
    with opener("c1") as c:
        ent = resolve_input(str(secret_file), allow_local_files=True)   # the investigator's input
        c.store.upsert_entity(ent)
        from osint_os.core import runtime

        async def fake_run(self, entity, **kw):
            seen.append(entity)
            if False:
                yield None
        monkeypatch.setattr(runtime.Runtime, "run", fake_run)
        async for _ in c.pivot(ent.id, actor="mcp:claude"):
            pass
        async for _ in c.pivot(ent.id, actor="cli", allow_local_files=True):
            pass
    assert "path" not in seen[0].attrs and seen[1].attrs["path"] == str(secret_file)


def test_resolver_shared_and_human_allowed(secret_file) -> None:
    ent = resolve_input(str(secret_file), allow_local_files=True)
    assert ent.type == "image" and ent.attrs["path"] == str(secret_file)
    with pytest.raises(LocalFileDenied):
        resolve_input(str(secret_file))
    assert resolve_input("example.com").id == "domain:example.com"


FOLDER = "divorce of Anna Muster"


async def test_no_tool_gives_a_local_path(make_gw, make_case, opener, tmp_path) -> None:
    """The folder of an examined file often has a name in it (1.0.0 S2)."""
    make_case("c1")
    file = tmp_path / FOLDER / "note.txt"
    file.parent.mkdir()
    file.write_text("x")
    with opener("c1") as c:
        ent = resolve_input(str(file), allow_local_files=True)
        ent.attrs["deep"] = [{"path": str(file), "log": f"read {file}, then {file.parent}. Done"}]
        ent.attrs["cut"] = f"{'x' * (300 - len(str(file.parent)) + 5)}\n{file.parent}"[:300]
        c.store.upsert_entity(ent)
        c.add_note(ent.id, f"see {file}", "cli")
        sha, _ = c.files.put(b"x")
        c.store.add_evidence(Evidence(sha256=sha, module="m", url=f"file://{file}", note=f"from {file}",
                                      entity_ids=[ent.id]))
        case_dir = str(c.path)
    gw = make_gw()
    for tool, args in (("entity_get", {"entity_id": ent.id}), ("graph_query", {}), ("findings", {}),
                       ("changes", {}), ("report", {"format": "json"}),
                       ("run_passive", {"input": str(file)})):
        text = json.dumps(await gw.call("mcp:claude", tool, {"case": "c1", **args}), ensure_ascii=False)
        assert "divorce" not in text and case_dir not in text and str(tmp_path) not in text, (tool, text)
        if tool == "entity_get":
            assert "read note.txt, then . Done" in text and "from note.txt" in text


async def test_no_local_path_in_errors_and_notes_of_a_run(make_gw, make_case, opener, tmp_path,
                                                          monkeypatch) -> None:
    make_case("c1")
    folder = tmp_path / FOLDER
    folder.mkdir()
    (folder / "note.txt").write_text("x")
    with opener("c1") as c:
        c.store.upsert_entity(resolve_input(str(folder / "note.txt"), allow_local_files=True))

    async def broken(*_a, **_k):
        raise ValueError(f"{folder}/note.txt has changed since it was added")

    async def told(*_a, **_k):
        yield {"kind": "module_error", "module": "m", "data": {"message": f"cannot open '{folder}/note.txt'"}}
        yield {"kind": "log", "module": "m", "data": {
            "level": "warning", "message": f"{'x' * (290 - len(str(tmp_path)))} {folder}/note.txt"}}
    monkeypatch.setattr("osint_os.core.case.Case.run", told)
    res = unwrap(await make_gw().call("mcp:claude", "run_passive", {"case": "c1", "input": "example.com",
                                                                   "modules": ["test.passive"]}))
    assert res["data"]["errors"] == [{"module": "m", "message": "cannot open 'note.txt'"}]
    assert "divorce" not in str(res) and res["data"]["notes"][0]["message"].endswith("x note.txt")
    monkeypatch.setattr(PolicyGateway, "_t_graph_query", broken)
    res = unwrap(await make_gw().call("mcp:claude", "graph_query", {"case": "c1"}))
    assert res["error"] == "note.txt has changed since it was added"


@pytest.mark.parametrize(("text", "want"), [
    ("https://e.example/home/kim/a.html and /home/kim/My case/b.txt",
     "https://e.example/home/kim/a.html and b.txt"),
    ("url:https://example.org/?next=/home/kim/a", "url:https://example.org/?next=/home/kim/a"),
    ("file:///srv/kim/a.txt", "a.txt"), ("~/kim/a.txt", "a.txt"),
    ("/media/osint/USB 1/a.txt: bad", "a.txt: bad"), ("error:/home/kim/divorce/a.txt", "error:a.txt"),
    ("and/or 1/2 /wiki/Main", "and/or 1/2 /wiki/Main"),
])
def test_only_local_folders_are_taken_out(text, want) -> None:
    assert hider()({"path": "/x", "a": [text]}) == {"a": [want]}


@pytest.mark.parametrize("error", [
    OSError(28, "No space left on device", "/home/kim/divorce/case.db"),
    sqlite3.OperationalError("disk I/O error"),
    CaseUnavailable("/home/kim/divorce/case.db cannot be opened now")])
async def test_a_case_that_cannot_be_opened_is_an_answer(make_gw, error) -> None:
    """The connection was closed without a word."""
    def opener(_name):
        raise error
    gw = make_gw()
    gw._open = opener
    res = unwrap(await gw.call("mcp:claude", "graph_query", {"case": "c1"}))
    assert not res["ok"] and res["error"] in (
        "No space left on device", "disk I/O error", "case.db cannot be opened now")
