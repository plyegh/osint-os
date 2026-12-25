"""Studio: source check (S1), OCR languages (M5), network mode without the self-test (P3)."""
from __future__ import annotations

import asyncio
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from osint_os.config import user_state_dir
from osint_os.core import ocr_langs
from osint_os.core import sources as source_check
from osint_os.core.entities import Entity
from osint_os.core.fsutil import ensure_private_dir
from osint_os.core.module import Module
from osint_os.studio import server as srv
from osint_os.studio import system
from osint_os.studio.security import Auth

from .test_server import AUTH, HOST, ORIGIN, TOKEN, make_case, read_sse


def slow(name: str, seconds: float) -> type[Module]:
    async def run(self, ctx, entity):
        await asyncio.sleep(seconds)
        yield Entity("ip", "1.1.1.1")
    return type("M", (Module,), {
        "name": name, "title": "T", "title_ko": "가", "description": "d", "category": "infra", "run": run,
        "input_types": frozenset({"domain"}), "hosts": ("api.example.org",), "timeout": 30.0,
        "probe": ("domain", "example.com")})


@pytest.fixture
def client(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    reg = {"test.quick": slow("test.quick", 0), "test.slow": slow("test.slow", 20)}
    app = srv.create_app(Auth(TOKEN), host=HOST, registry=reg, native_confirm="never", static_dir=tmp_path)
    with TestClient(app, base_url=ORIGIN) as c:
        yield c


def test_needs_the_token(client) -> None:
    assert client.get("/api/sources").status_code == 401
    assert client.post("/api/sources/check").status_code == 401
    assert client.delete("/api/sources/check").status_code == 401
    assert client.get("/api/sources/check/x/events").status_code == 401
    assert client.get("/api/ocr/languages").status_code == 401
    assert client.get("/api/system/net").status_code == 401


def test_check_and_result(client) -> None:
    before = client.get("/api/sources", headers=AUTH).json()
    assert before["checked_at"] is None and before["running"] is None
    assert {"name", "title", "title_ko", "state", "detail", "ms"} <= before["sources"][0].keys()
    r = client.post("/api/sources/check", headers=AUTH, json={"names": ["test.quick"]})
    assert r.status_code == 202
    events = read_sse(client, f"/api/sources/check/{r.json()['id']}/events")
    kinds = [d["kind"] for e, d in events if e == "run"]
    assert kinds == ["sources_started", "source_checked", "sources_finished"] and events[-1][0] == "end"
    row = events[1][1]["data"]
    assert row["name"] == "test.quick" and row["title_ko"] == "가" and row["state"] in ("changed", "works")
    after = client.get("/api/sources", headers=AUTH).json()
    assert after["checked_at"] and [s["state"] for s in after["sources"]] == [row["state"], None]
    assert client.get("/api/cases", headers=AUTH).json() == []      # nothing goes into a case


def test_one_at_a_time_and_stop(client, monkeypatch) -> None:
    id_ = client.post("/api/sources/check", headers=AUTH, json={"names": ["test.slow"]}).json()["id"]
    assert client.get("/api/sources", headers=AUTH).json()["running"] == id_
    r = client.post("/api/sources/check", headers=AUTH)
    assert r.status_code == 409 and r.json()["code"] == "check_running"
    r = client.post("/api/system/net", headers=AUTH, json={"mode": "tor", "confirm": True})
    assert r.status_code == 409
    started = time.monotonic()
    assert client.delete("/api/sources/check", headers=AUTH).status_code == 204
    assert time.monotonic() - started < 5
    last = [d for e, d in read_sse(client, f"/api/sources/check/{id_}/events") if e == "run"][-1]
    assert last["kind"] == "sources_finished" and last["data"]["status"] == "cancelled"
    assert client.get("/api/sources", headers=AUTH).json()["running"] is None
    assert client.post("/api/sources/check", headers=AUTH, json={"names": ["test.quick"]}).status_code == 202
    assert client.delete("/api/sources/check", headers=AUTH).status_code == 204     # nothing to stop: fine
    assert client.delete("/api/sources/check", headers=AUTH).status_code == 204


def test_the_mode_waits_for_a_check_of_another_program(client, monkeypatch) -> None:
    """A check that was started in a terminal holds the lock file; Studio does not know of it otherwise."""
    done = []
    monkeypatch.setattr(system, "set_net_mode", lambda mode: done.append(mode) or {"mode": mode})
    state = ensure_private_dir(user_state_dir())
    other = subprocess.Popen(
        [sys.executable, "-c", "import sys; from pathlib import Path\n"
         "from osint_os.core.watch import only_one\n"
         "with only_one(Path(sys.argv[1]), sys.argv[2]) as free:\n"
         "    print(free, flush=True); sys.stdin.read()", str(state), source_check._LOCK],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        assert other.stdout.readline() == "True\n"
        r = client.post("/api/system/net", headers=AUTH, json={"mode": "tor", "confirm": True})
        assert r.status_code == 409 and r.json()["code"] == "check_running" and not done
    finally:
        other.communicate()
    r = client.post("/api/system/net", headers=AUTH, json={"mode": "tor", "confirm": True})
    assert r.status_code == 200 and done == ["tor"]


def test_no_check_starts_while_the_mode_changes(client, monkeypatch) -> None:
    seen = []

    def change(mode):
        with pytest.raises(source_check.CheckRunning), source_check.no_check():
            pass
        seen.append(mode)
        return {"mode": mode}
    monkeypatch.setattr(system, "set_net_mode", change)
    assert client.post("/api/system/net", headers=AUTH, json={"mode": "tor", "confirm": True}).is_success
    assert seen == ["tor"]


def test_bad_requests(client) -> None:
    def post(body):
        return client.post("/api/sources/check", headers=AUTH, json=body).status_code
    assert post({"names": ["nope"]}) == 404 and post({"names": []}) == 422 and post({"x": 1}) == 422
    assert client.get("/api/sources/check/nope/events", headers=AUTH).status_code == 404
    assert client.get("/api/sources/check/a%20b/events", headers=AUTH).status_code == 400
    make_case(client)
    id_ = client.post("/api/sources/check", headers=AUTH, json={"names": ["test.quick"]}).json()["id"]
    assert client.get(f"/api/cases/acme/runs/{id_}/events", headers=AUTH).status_code == 404


def test_ocr_languages(client, monkeypatch) -> None:
    monkeypatch.setattr(ocr_langs, "installed", lambda: {"eng", "kor", "jpn", "rus"})
    rows = client.get("/api/ocr/languages", headers=AUTH).json()
    assert {"id": "ara", "name": "Arabic", "name_ko": "아랍어", "installed": False} in rows
    make_case(client)
    assert client.get("/api/cases/acme", headers=AUTH).json()["ocr_langs"] == ["eng", "kor"]

    def patch(langs):
        return client.patch("/api/cases/acme", headers=AUTH, json={"ocr_langs": langs})
    assert patch(["jpn", "eng"]).json()["ocr_langs"] == ["jpn", "eng"]
    for bad in ([], ["ara"], ["eng", "kor", "jpn", "rus"], ["../x"]):
        assert patch(bad).status_code == 422 and patch(bad).json()["code"] == "bad_ocr_langs"
    assert client.get("/api/cases/acme", headers=AUTH).json()["ocr_langs"] == ["jpn", "eng"]


def test_network_mode_does_not_wait_for_the_self_test(client, monkeypatch, tmp_path) -> None:
    def doctor():
        raise AssertionError("the self-test was started")
    monkeypatch.setattr(system, "doctor", doctor)
    assert client.get("/api/system/net", headers=AUTH).json()["mode"] == "unknown"      # not our system
    helper, state = tmp_path / "osint-net", tmp_path / "run" / "net-mode"
    helper.touch()
    state.parent.mkdir()
    monkeypatch.setattr(system, "NET_HELPER", helper)
    monkeypatch.setattr(system, "MODE_FILE", state)
    asked = []
    monkeypatch.setattr(system, "_run", lambda argv, timeout, **e: asked.append(argv) or (
        0, b'{"mode": "tor", "tor_strict": false, "tor": "active"}'))
    for mode in ("direct", "tor"):
        state.write_text(mode + "\n")
        assert client.get("/api/system/net", headers=AUTH).json() == {"mode": mode, "available": True}
    assert not asked
    for text in ("tor-strict", "garbage"):      # strict is said only when the firewall enforces it
        state.write_text(text)
        assert client.get("/api/system/net", headers=AUTH).json()["mode"] == "tor"
    assert len(asked) == 2
