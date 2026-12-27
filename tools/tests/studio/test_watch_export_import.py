"""0.6.0 routes: watches and changes (E1), automatic check (E2), open exports (E3), case import (E4)."""
from __future__ import annotations

import contextlib
import errno
import hashlib
import os
import re
import shutil
import sqlite3
import stat
import sys
import time
import types
from pathlib import Path
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

from osint_os import api
from osint_os.core import watch
from osint_os.core.case import Case
from osint_os.core.entities import Entity, Relation
from osint_os.core.errors import CaseDamaged
from osint_os.studio import server as srv
from osint_os.studio.security import Auth

from .test_server import AUTH, HOST, ORIGIN, TOKEN, EchoModule, client, make_case, read_sse, static_dir  # noqa: F401

RAW = {**AUTH, "Content-Type": "application/octet-stream"}
BASE = "/api/cases/acme"


def test_new_routes_need_the_token(client):  # noqa: F811
    make_case(client)
    for method, url in [
            ("GET", f"{BASE}/watches"), ("POST", f"{BASE}/watches"), ("DELETE", f"{BASE}/watches/1"),
            ("POST", f"{BASE}/watches/1/run"), ("GET", f"{BASE}/changes"), ("POST", f"{BASE}/changes/seen"),
            ("GET", "/api/watch/auto"), ("PUT", "/api/watch/auto"), ("POST", f"{BASE}/exports"),
            ("GET", f"{BASE}/exports/x"), ("POST", "/api/cases/import")]:
        assert client.request(method, url).status_code == 401, (method, url)


def broken_pages() -> sqlite3.DatabaseError:
    e = sqlite3.DatabaseError("database disk image is malformed")
    e.sqlite_errorcode = sqlite3.SQLITE_CORRUPT
    return e


# ----------------------------------------------------------------------------- watches
class Moving(EchoModule):
    """Gives other addresses on every call."""
    answers = [["93.184.215.14", "93.184.215.15"], ["93.184.215.14", "93.184.215.16"]]
    calls = 0

    async def run(self, ctx, entity):
        ips = type(self).answers[min(type(self).calls, 1)]
        type(self).calls += 1
        for ip in ips:
            yield Entity("ip", ip)


def test_watch_life(client, static_dir):  # noqa: F811
    Moving.calls = 0
    app = srv.create_app(Auth(TOKEN), host=HOST, registry={Moving.name: Moving}, native_confirm="never",
                         static_dir=static_dir)
    with TestClient(app, base_url=ORIGIN) as c:
        make_case(c)
        with api.open_case("acme") as case:
            case.store.upsert_entity(Entity("domain", "example.com", trust="analyst"))
        body = {"entity_id": "domain:example.com", "modules": [Moving.name], "every": "daily"}
        r = c.post(f"{BASE}/watches", headers=AUTH, json=body)
        assert r.status_code == 201, r.text
        w = r.json()
        assert w["every"] == "daily" and w["last_run"] is None

        def check() -> dict:
            r = c.post(f"{BASE}/watches/{w['id']}/run", headers=AUTH)
            assert r.status_code == 202, r.text
            events = read_sse(c, f"{BASE}/runs/{r.json()['run_id']}/events")
            return next(e["data"] for n, e in events if n == "run" and e["kind"] == "finished")

        assert check()["changes"] == 0                      # the baseline
        assert check()["changes"] == 2
        history = c.get(f"{BASE}/runs", headers=AUTH).json()["history"]
        assert [h["watch"] for h in history] == [{"first": 1, "changes": 0, "missed": 0, "waiting": 0},
                                                 {"first": 0, "changes": 2, "missed": 0, "waiting": 0}]
        got = c.get(f"{BASE}/changes", headers=AUTH).json()
        assert {(x["kind"], x["subject"]) for x in got} == {("added", "ip:93.184.215.16"),
                                                            ("removed", "ip:93.184.215.15")}
        assert c.get(f"{BASE}/changes", params={"since": time.time() + 60}, headers=AUTH).json() == []
        assert c.get(f"{BASE}/changes", params={"since": "nan"}, headers=AUTH).status_code == 422
        assert c.get(f"{BASE}/watches", headers=AUTH).json()[0]["unseen"] == 2
        seen = {"up_to": max(x["id"] for x in got)}
        assert c.post(f"{BASE}/changes/seen", headers=AUTH, json=seen).status_code == 204
        assert c.get(f"{BASE}/watches", headers=AUTH).json()[0]["unseen"] == 0
        # the interval is changed by adding the same watch again
        r = c.post(f"{BASE}/watches", headers=AUTH, json={**body, "every": "weekly"})
        assert (r.json()["id"], r.json()["every"]) == (w["id"], "weekly")
        assert c.delete(f"{BASE}/watches/{w['id']}", headers=AUTH).status_code == 204
        assert c.delete(f"{BASE}/watches/{w['id']}", headers=AUTH).status_code == 404
        assert c.post(f"{BASE}/watches/{w['id']}/run", headers=AUTH).status_code == 404
        assert len(c.get(f"{BASE}/changes", headers=AUTH).json()) == 2


def test_watch_refusals(client):  # noqa: F811
    make_case(client)
    ask = lambda **kw: client.post(f"{BASE}/watches", headers=AUTH, json=kw).status_code  # noqa: E731
    assert ask(entity_id="domain:nope.example") == 404
    assert ask(entity_id="domain:nope.example", every="hourly") == 422
    assert ask(entity_id="domain:nope.example", level_max="active") == 422
    assert client.delete(f"{BASE}/watches/x", headers=AUTH).status_code == 422


def test_active_module_is_never_watched(static_dir):  # noqa: F811
    class Loud(EchoModule):
        level = "active"
    app = srv.create_app(Auth(TOKEN), host=HOST, registry={Loud.name: Loud}, native_confirm="never",
                         static_dir=static_dir)
    with TestClient(app, base_url=ORIGIN) as c:
        make_case(c)
        with api.open_case("acme") as case:
            case.store.upsert_entity(Entity("domain", "example.com"))
        r = c.post(f"{BASE}/watches", headers=AUTH,
                   json={"entity_id": "domain:example.com", "modules": [Loud.name]})
        assert r.status_code == 403


def test_automatic_check_switch(client, monkeypatch):  # noqa: F811
    state = {"enabled": False, "available": True}
    monkeypatch.setattr(watch, "auto_status", lambda: dict(state))
    monkeypatch.setattr(watch, "auto_set", lambda on: state.update(enabled=on))
    nothing = {"cases": 0, "items": 0}
    assert client.get("/api/watch/auto", headers=AUTH).json() == {**state, "scheduled": nothing}
    for name in ("one", "two"):                 # the switch covers every case
        make_case(client, name)
        with api.open_case(name) as case:
            for host in ("a.example", "b.example"):
                case.store.upsert_entity(Entity("domain", host))
                case.add_watch(f"domain:{host}", modules=["infra.dns"], actor="gui",
                               every="daily" if name == "one" else "manual")
    assert client.get("/api/watch/auto", headers=AUTH).json()["scheduled"] == {"cases": 1, "items": 2}
    assert client.put("/api/watch/auto", headers=AUTH, json={"enabled": True}).json()["enabled"] is True
    assert client.put("/api/watch/auto", headers=AUTH, json={}).status_code == 422

    def broken(on: bool) -> None:
        raise RuntimeError("no user manager")
    monkeypatch.setattr(watch, "auto_set", broken)
    r = client.put("/api/watch/auto", headers=AUTH, json={"enabled": False})
    assert r.status_code == 503 and r.json()["code"] == "unavailable"


# ----------------------------------------------------------------------------- exports
def test_export_is_a_private_download(client, monkeypatch):  # noqa: F811
    make_case(client)
    with api.open_case("acme") as case:
        case.update_settings(title="한성 도메인/조사")
    monkeypatch.setattr(Case, "export_data", lambda self, fmt, out: (out.write_text(fmt), out)[1],
                        raising=False)
    seen = set()
    for fmt, ext in [("csv", ".csv.zip"), ("graphml", ".graphml"), ("stix", ".stix.json"),
                     ("geojson", ".geojson"), ("csv", ".csv.zip")]:
        r = client.post(f"{BASE}/exports", headers=AUTH, json={"format": fmt})
        assert r.status_code == 201, r.text
        d = r.json()
        assert set(d) == {"name", "url", "size", "path"} and d["name"].endswith(ext) and d["name"] not in seen
        seen.add(d["name"])
        got = client.get(d["url"], headers=AUTH)
        assert got.text == fmt and got.headers["content-type"] == "application/octet-stream"
        # the saved copy is named after the title of the case
        assert got.headers["content-disposition"].startswith("attachment")
        assert d["name"].startswith("한성 도메인_조사-2")
        assert quote(d["name"]) in got.headers["content-disposition"]
    root = api.cases_root() / "acme" / "exports"
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    assert client.post(f"{BASE}/exports", headers=AUTH, json={"format": "exe"}).status_code == 422
    (root / "link").symlink_to("/etc/passwd")
    assert client.get(f"{BASE}/exports/link", headers=AUTH).status_code == 404
    assert client.get(f"{BASE}/exports/..%2fcase.db", headers=AUTH).status_code in (400, 404)
    assert "export.request" in client.get(f"{BASE}/audit", headers=AUTH).text


@pytest.mark.skipif(shutil.which("zstd") is None, reason="zstd binary missing")
def test_archive_says_whether_it_can_be_imported_again(client, static_dir):  # noqa: F811
    make_case(client)

    def export(c) -> dict:
        r = c.post(f"{BASE}/exports", headers=AUTH, json={"format": "archive"})
        assert r.status_code == 201, r.text
        return r.json()["import_problem"]
    assert export(client) is None
    app = srv.create_app(Auth(TOKEN), host=HOST, static_dir=static_dir, max_upload=100)
    with TestClient(app, base_url=ORIGIN) as c:
        assert export(c)["code"] == "upload_too_large"
    with api.open_case("acme") as case:
        sha, _ = case.files.put(b"evidence")
        path = case.files.path_for(sha)
    path.chmod(0o600)
    path.write_bytes(b"changed")
    assert export(client)["code"] == "hash"


@pytest.mark.parametrize(("exc", "status"), [(RuntimeError("zstd is required"), 503), (CaseDamaged("x"), 409),
                                             (broken_pages(), 409)])
def test_export_failures(client, monkeypatch, exc, status):  # noqa: F811
    make_case(client)

    def fail(self, out):
        raise exc
    monkeypatch.setattr(Case, "export", fail)
    assert client.post(f"{BASE}/exports", headers=AUTH, json={"format": "archive"}).status_code == status


# ----------------------------------------------------------------------------- import
@pytest.fixture
def importer(monkeypatch):
    """The engine side replaced: records what it was given; ``then`` decides how it ends."""
    class ImportRefused(ValueError):
        def __init__(self, code: str) -> None:
            super().__init__("why")
            self.code = code
    fake = types.ModuleType("osint_os.core.importer")
    fake.ImportRefused = ImportRefused          # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "osint_os.core.importer", fake)
    rec = types.SimpleNamespace(seen=[], names=[], then=None, refused=ImportRefused)

    def import_case(path, *, name=None, actor):
        rec.names.append(name)
        if name is None and (api.cases_root() / "taken-over").exists():
            raise FileExistsError("there")
        rec.seen.append((Path(path), Path(path).read_bytes(), stat.S_IMODE(os.stat(path).st_mode), actor))
        if isinstance(rec.then, BaseException):
            raise rec.then
        return api.create_case(name or "taken-over")
    monkeypatch.setattr(api, "import_case", import_case, raising=False)
    return rec


def left() -> list[Path]:
    return list(api.cases_root().glob(".tmp-*"))


def test_import_streams_to_a_private_file(client, importer):  # noqa: F811
    data = os.urandom(300_000)                   # larger than the JSON body limit of the fixture
    r = client.post("/api/cases/import", headers=RAW, content=data)
    assert r.status_code == 201 and r.json() == {"name": "taken-over", "imported": None, "before": []}
    (path, got, mode, actor), = importer.seen
    assert got == data and mode == 0o600 and actor == "gui"
    assert path.parent == api.cases_root()       # a disk, not a /tmp that may live in memory
    assert not path.exists() and not left()
    # a case of that name is never touched: the second one gets a name of its own
    second = client.post("/api/cases/import", headers=RAW, content=data)
    assert second.status_code == 201 and second.json()["name"].startswith("case-")
    assert importer.names[:2] == [None, None] and importer.names[2] == second.json()["name"]


def test_import_errors_carry_a_code_and_leave_nothing(client, importer):  # noqa: F811
    for exc, status, code in [(importer.refused("bad_hash"), 422, "bad_hash"),
                              (OSError(errno.ENOSPC, "full"), 507, "no_space"),
                              (ValueError("odd"), 400, None), (RuntimeError("no zstd"), 503, None)]:
        importer.then = exc
        r = client.post("/api/cases/import", headers=RAW, content=b"x")
        assert (r.status_code, r.json().get("code")) == (status, code)
        assert not left()
    assert client.post("/api/cases/import", headers=RAW, content=b"").json()["code"] == "empty"


def test_import_limits(client, static_dir, importer, monkeypatch):  # noqa: F811
    app = srv.create_app(Auth(TOKEN), host=HOST, static_dir=static_dir, max_upload=1000)
    with TestClient(app, base_url=ORIGIN) as c:
        assert c.post("/api/cases/import", headers=RAW, content=b"x" * 1001).status_code == 413
        assert c.post("/api/cases/import", headers=RAW, content=iter([b"x"])).status_code == 411
        monkeypatch.setattr(srv, "UPLOAD_RESERVE", 1 << 62)
        r = c.post("/api/cases/import", headers=RAW, content=b"x")
        assert r.status_code == 507 and r.json()["code"] == "no_space"
    assert not importer.seen


def test_archives_of_a_killed_studio_are_removed_at_start(static_dir):  # noqa: F811
    root = api.cases_root()
    root.mkdir(parents=True, exist_ok=True)
    old, new, other = root / ".tmp-import-old", root / ".tmp-import-new", root / ".tmp-x"
    for p in (old, new, other):
        p.write_bytes(b"x")
    os.utime(old, (1, 1))
    os.utime(other, (1, 1))
    with TestClient(srv.create_app(Auth(TOKEN), host=HOST, static_dir=static_dir), base_url=ORIGIN):
        pass
    assert not old.exists() and new.exists() and other.exists()


def test_import_that_is_cut_off_leaves_nothing(static_dir, importer):  # noqa: F811
    """The browser goes away in the middle of the upload (raw ASGI: TestClient always sends all)."""
    import asyncio
    app = srv.create_app(Auth(TOKEN), host=HOST, native_confirm="never", static_dir=static_dir)
    messages = [{"type": "http.request", "body": b"x" * 1000, "more_body": True}, {"type": "http.disconnect"}]
    during: list[list[Path]] = []

    async def receive():
        during.append(left())
        return messages.pop(0)

    async def send(_):
        pass
    headers = [(b"host", HOST.encode()), (b"authorization", AUTH["Authorization"].encode()),
               (b"content-length", b"5000"), (b"content-type", b"application/octet-stream")]
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
             "path": "/api/cases/import", "raw_path": b"/api/cases/import", "query_string": b"",
             "headers": headers, "scheme": "http", "server": ("127.0.0.1", 8765), "client": ("127.0.0.1", 1)}
    with contextlib.suppress(Exception):
        asyncio.run(app(scope, receive, send))
    assert during[-1] and not left() and not importer.seen


def test_a_stalled_upload_stops_nobody_else(static_dir, importer, monkeypatch):  # noqa: F811
    """One upload hangs after a few bytes: another import still works, and the first is given up."""
    import asyncio
    monkeypatch.setattr(srv, "UPLOAD_IDLE", 0.5)
    app = srv.create_app(Auth(TOKEN), host=HOST, native_confirm="never", static_dir=static_dir)

    def call(length: int):
        headers = [(b"host", HOST.encode()), (b"authorization", AUTH["Authorization"].encode()),
                   (b"content-length", str(length).encode()), (b"content-type", b"application/octet-stream")]
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
                 "path": "/api/cases/import", "raw_path": b"/api/cases/import", "query_string": b"",
                 "headers": headers, "scheme": "http", "server": ("127.0.0.1", 8765),
                 "client": ("127.0.0.1", 1)}
        sent: list[dict] = []
        first = [{"type": "http.request", "body": b"xyz", "more_body": length != 3}]

        async def receive():
            if first:
                return first.pop()
            await asyncio.sleep(3600)

        async def send(m):
            sent.append(m)
        return app(scope, receive, send), sent

    async def both():
        slow, slow_sent = call(100_000)
        task = asyncio.create_task(slow)
        await asyncio.sleep(0.1)
        quick, quick_sent = call(3)
        await asyncio.wait_for(quick, 5)
        assert quick_sent[0]["status"] == 201 and not slow_sent and not task.done()
        await asyncio.wait_for(task, 5)
        assert slow_sent[0]["status"] == 408 and b"cut_off" in slow_sent[1]["body"]
    asyncio.run(both())
    assert not left()


def test_an_import_says_so(client, importer, monkeypatch):  # noqa: F811
    make_case(client)
    data = b"archive"
    came = {"at": 5.0, "sha256": hashlib.sha256(data).hexdigest(), "missing_evidence": 2}
    real = Case.settings.fget
    monkeypatch.setattr(Case, "settings", property(lambda self: {**real(self), "imported": came}))
    r = client.post("/api/cases/import", headers=RAW, content=data)
    assert r.json() == {"name": "taken-over", "imported": came, "before": ["acme"]}
    assert client.get(BASE, headers=AUTH).json()["imported"] == came
    assert {c["name"]: c["imported"] for c in client.get("/api/cases", headers=AUTH).json()}["acme"] == came
    assert client.post("/api/cases/import", headers=RAW, content=b"other").json()["before"] == []


# ----------------------------------------------------------------------------- after the review of 0.6.0
def test_sources_of_a_watch_and_what_is_gone(client, monkeypatch):  # noqa: F811
    make_case(client)
    rows = [{"module": "infra.dns", "resolves_target": True, "chosen": True, "why": ""}]
    left = {"ip:1.2.3.4": {"since": 1.0, "module": "infra.dns", "watch_id": 1}}
    monkeypatch.setattr(Case, "watch_sources", lambda self, e: rows if e == "url:https://a/b?c" else [],
                        raising=False)
    monkeypatch.setattr(Case, "gone", lambda self: left, raising=False)
    get = lambda u, **kw: client.get(f"{BASE}{u}", headers=AUTH, **kw)  # noqa: E731
    assert get("/watches/sources", params={"entity_id": "url:https://a/b?c"}).json() == rows
    assert get("/watches/sources").status_code == 422
    assert get("/gone").json()["ip:1.2.3.4"]["module"] == "infra.dns"
    for url in ("/watches/sources?entity_id=x", "/gone"):
        assert client.get(f"{BASE}{url}").status_code == 401


def test_graph_says_what_a_registration_contact_is(client):  # noqa: F811
    make_case(client)
    with api.open_case("acme") as case:
        d, o = Entity("domain", "example.com"), Entity("organization", "Reg Inc.")
        case.store.upsert_entity(d)
        case.store.upsert_entity(o)
        case.store.upsert_relation(Relation(d.id, o.id, "registered_by", attrs={"role": "registrar"}))
        case.store.upsert_relation(Relation(d.id, o.id, "mentions"))
    edges = client.get(f"{BASE}/graph", headers=AUTH).json()["edges"]
    assert {e["data"]["kind"]: e["data"].get("role") for e in edges} == {"registered_by": "registrar",
                                                                         "mentions": None}


# ----------------------------------------------------------------------------- with the real engine
def test_round_trip_with_the_real_engine(client):  # noqa: F811
    make_case(client)
    with api.open_case("acme") as case:
        case.update_settings(title="부산항 조사", allow_external_llm=True)
        case.store.upsert_entity(Entity("keyword", "=cmd()", trust="analyst"))
        case.store.upsert_entity(Entity("geo", "37.566500,126.978000"))
    for fmt in ("csv", "graphml", "stix", "geojson"):
        r = client.post(f"{BASE}/exports", headers=AUTH, json={"format": fmt})
        assert r.status_code == 201, r.text
        assert len(client.get(r.json()["url"], headers=AUTH).content) == r.json()["size"] > 0
    r = client.post(f"{BASE}/exports", headers=AUTH, json={"format": "archive"})
    if r.status_code == 503:
        pytest.skip("no zstd here")
    archive = client.get(r.json()["url"], headers=AUTH).content
    r = client.post("/api/cases/import", headers=RAW, content=archive)
    assert r.status_code == 201, r.text
    name = r.json()["name"]
    assert name != "acme"
    info = client.get(f"/api/cases/{name}", headers=AUTH).json()
    assert info["title"] == "부산항 조사" and not info["allow_external_llm"] and info["scope"] == []
    assert info["counts"]["entities"] == 2
    for bad, code in [(b"PK" + archive, "not_an_archive"), (archive[: len(archive) // 2], "damaged")]:
        r = client.post("/api/cases/import", headers=RAW, content=bad)
        assert (r.status_code, r.json()["code"]) == (422, code)
    assert not left()


def test_the_frontend_has_words_for_every_code() -> None:
    from osint_os.core.importer import ImportRefused
    page = Path(__file__).parents[3] / "gui" / "src" / "components" / "Cases.jsx"
    if not page.is_file():
        pytest.skip("frontend sources not here")
    codes = re.findall(r"\b[a-z_]+(?=[,.])", ImportRefused.__doc__.split("``code``:")[1])
    text = page.read_text(encoding="utf-8")
    assert len(codes) >= 12 and [c for c in codes if f"{c}: '" not in text] == []
