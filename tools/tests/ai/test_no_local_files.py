"""Review H-1: AI clients must not make the engine read local files (hash / EXIF) through
run_passive / request_active / pivot. The gateway and Case.run share one resolver."""
from __future__ import annotations

from pathlib import Path

import pytest

from osint_os.core.case import LocalFileDenied, resolve_input
from osint_os.core.entities import Entity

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
