"""1.0.0: nothing is left out in silence (E1), a full disk is not damage (E4), a lock and idle connections do
not stop Studio (E8), time zone (U5), live session (U2), guides of the system (U7)."""
from __future__ import annotations

import asyncio
import contextlib
import errno
import json
import os
import socket
import sqlite3
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from osint_os import api
from osint_os.core.case import Case
from osint_os.core.entities import Entity
from osint_os.core.errors import CaseUnavailable
from osint_os.studio import connections, shell, system
from osint_os.studio import server as srv
from osint_os.studio.security import FRAME_CSP, Auth

from .test_server import (  # noqa: F401
    AUTH,
    HOST,
    ORIGIN,
    REGISTRY,
    TOKEN,
    EchoModule,
    _approval,
    client,
    make_case,
    read_sse,
    static_dir,
)

BASE = "/api/cases/acme"


def database_error(code: int, text: str = "disk I/O error") -> sqlite3.OperationalError:
    e = sqlite3.OperationalError(text)
    e.sqlite_errorcode = code
    return e


# ----------------------------------------------------------------------------- E1
def test_items_in_parts_and_their_number(client):  # noqa: F811
    make_case(client)
    with api.open_case("acme") as case:
        for i in range(7):
            case.store.upsert_entity(Entity("domain", f"d{i}.example"))
        case.store.upsert_entity(Entity("email", "a@d1.example"))
    get = lambda url: client.get(BASE + url, headers=AUTH).json()  # noqa: E731
    parts = [get(f"/entities?limit=3&offset={n}") for n in (0, 3, 6, 9)]
    assert [len(x) for x in parts] == [3, 3, 2, 0]
    assert len({e["id"] for x in parts for e in x}) == 8
    assert get("/entities/count") == {"total": 8}
    assert get("/entities/count?q=d1.example") == {"total": 2}
    assert get("/entities/count?q=d1.example&type=email") == {"total": 1}
    assert client.get(f"{BASE}/entities/count").status_code == 401


# ----------------------------------------------------------------------------- E4
@pytest.mark.parametrize(("exc", "status", "code"), [
    (database_error(sqlite3.SQLITE_FULL), 503, "case_unavailable"),
    (database_error(sqlite3.SQLITE_IOERR | 10 << 8), 503, "case_unavailable"),      # an extended code
    (database_error(sqlite3.SQLITE_CANTOPEN), 503, "case_unavailable"),
    (database_error(sqlite3.SQLITE_READONLY), 503, "case_unavailable"),
    (PermissionError(errno.EACCES, "Permission denied"), 503, "case_unavailable"),
    (OSError(errno.EROFS, "Read-only file system"), 503, "case_unavailable"),
    (CaseUnavailable("x"), 503, "case_unavailable"),
    (database_error(sqlite3.SQLITE_BUSY, "database is locked"), 503, None),
    (database_error(sqlite3.SQLITE_ERROR, "no such table"), 500, None),
    (database_error(sqlite3.SQLITE_CORRUPT), 409, None),
    (database_error(sqlite3.SQLITE_NOTADB), 409, None),
])
def test_only_a_broken_file_is_called_damaged(client, monkeypatch, exc, status, code):  # noqa: F811
    make_case(client)

    def fail(self, *a, **kw):
        raise exc
    monkeypatch.setattr(Case, "gone", fail)
    r = client.get(f"{BASE}/gone", headers=AUTH)
    assert (r.status_code, r.json().get("code")) == (status, code)
    assert ("damaged" in r.text) == (status == 409)


def test_a_case_that_cannot_be_opened_now_is_listed_as_such(client, monkeypatch):  # noqa: F811
    make_case(client)
    make_case(client, "other")
    real = api.open_case
    monkeypatch.setattr(srv.api, "open_case", real)

    def open_case(self, name):
        if name == "other":
            raise PermissionError(errno.EACCES, "Permission denied")
        return real(name)
    monkeypatch.setattr(srv.Studio, "open_case", open_case)
    got = {c["name"]: c for c in client.get("/api/cases", headers=AUTH).json()}
    assert got["other"]["unavailable"] is True and "damaged" not in got["other"]
    assert not got["acme"].get("unavailable")
    assert client.get("/api/approvals", headers=AUTH).status_code == 200


# ----------------------------------------------------------------------------- E8
def test_a_foreign_lock_does_not_block_studio(client):  # noqa: F811
    make_case(client)
    other = sqlite3.connect(api.cases_root() / "acme" / "case.db", isolation_level=None)
    started: list = []
    run = threading.Thread(target=lambda: started.append(client.post(
        f"{BASE}/runs", headers=AUTH, json={"input": "example.com"})))
    other.execute("BEGIN IMMEDIATE")
    try:
        run.start()
        time.sleep(0.5)                     # now the run waits for the lock
        t0 = time.monotonic()
        assert client.get("/api/health", headers=AUTH).status_code == 200
        assert client.get(f"{BASE}/entities", headers=AUTH).status_code == 200      # reading needs no lock
        assert time.monotonic() - t0 < 1.5 and not started
    finally:
        other.execute("ROLLBACK")
        other.close()
    run.join(15)
    assert started[0].status_code == 202
    assert read_sse(client, f"{BASE}/runs/{started[0].json()['run_id']}/events")[-1][1]["status"] == "ok"


# ----------------------------------------------------------------------------- idle connections
@pytest.fixture
def running(static_dir):  # noqa: F811
    """The server with the settings of the program."""
    sock = srv.bind_socket(0)
    port = sock.getsockname()[1]
    server = uvicorn.Server(srv.http_config(srv.create_app(
        Auth(TOKEN), host=f"127.0.0.1:{port}", registry=REGISTRY, static_dir=static_dir)))
    t = threading.Thread(target=lambda: asyncio.run(server.serve(sockets=[sock])))
    t.start()
    while not server.started:
        time.sleep(0.01)
    yield port
    server.should_exit = True
    t.join(10)


def ask(port: int) -> int:
    import http.client
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    with contextlib.closing(c):
        c.request("GET", "/api/health", headers=AUTH)
        return c.getresponse().status


@pytest.mark.parametrize("sent", [b"", b"GET / HTTP/1.1\r\nHost: "])
def test_idle_connections_do_not_stop_studio(running, sent):
    socks = []
    try:
        for _ in range(100):
            s = socket.create_connection(("127.0.0.1", running), timeout=5)
            if sent:
                with contextlib.suppress(OSError):
                    s.sendall(sent)
            socks.append(s)
        time.sleep(0.2)
        assert ask(running) == 200
    finally:
        for s in socks:
            s.close()


def test_a_silent_connection_is_closed(running, monkeypatch):
    monkeypatch.setattr(connections, "FIRST_REQUEST", 0.2)
    with socket.create_connection(("127.0.0.1", running), timeout=5) as s:
        assert s.recv(1) == b""


# ----------------------------------------------------------------------------- approvals
def test_quiet_cases_are_not_opened_again(client, monkeypatch):  # noqa: F811
    for name in ("acme", "quiet"):
        make_case(client, name)
    old = time.time() - 600

    def age():
        nonlocal old
        old += 60
        for p in api.cases_root().glob("*/case.db*"):
            os.utime(p, (old, old))
    opened: list[str] = []
    real = srv.Studio.open_case
    monkeypatch.setattr(srv.Studio, "open_case", lambda self, n: opened.append(n) or real(self, n))
    ask_all = lambda: [a["id"] for a in client.get("/api/approvals", headers=AUTH).json()]  # noqa: E731
    age()
    assert ask_all() == [] and sorted(opened) == ["acme", "quiet"]
    opened.clear()
    assert ask_all() == [] and opened == []
    new = _approval()                               # written by another program
    assert ask_all() == [new] and opened == ["acme"]
    age()                                           # one that waits is always read again
    assert ask_all() == [new] and ask_all() == [new]
    assert client.post(f"/api/approvals/{new}/deny", headers=AUTH, json={"case": "acme"}).status_code == 200
    assert ask_all() == []


# ----------------------------------------------------------------------------- U2, U5, U7
def test_live_session_is_told(client, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setattr(system, "LIVE_MEDIUM", tmp_path / "medium")
    assert client.get("/api/health", headers=AUTH).json()["live"] is False
    (tmp_path / "medium").mkdir()
    assert client.get("/api/health", headers=AUTH).json()["live"] is True


def test_time_zone_setting(client):  # noqa: F811
    put = lambda **kw: client.put("/api/prefs", headers=AUTH, json=kw).status_code  # noqa: E731
    assert client.get("/api/prefs", headers=AUTH).json()["tz"] is None
    assert put(tz="America/Argentina/Buenos_Aires") == 200 and put(tz=None) == 200
    for bad in ("../etc/passwd", "/etc/localtime", "Asia/", "a b", "x" * 200):
        assert put(tz=bad) == 422, bad


@pytest.mark.parametrize(("saved", "tz"), [
    ({"lang": "ko", "utc": True}, "UTC"), ({"lang": "ko", "utc": False}, None),
    ({"lang": "ko", "of_a_later_version": 1}, None)])
def test_settings_of_another_version_are_kept(client, saved, tz):  # noqa: F811
    srv.prefs_path().parent.mkdir(parents=True, exist_ok=True)
    srv.prefs_path().write_text(json.dumps(saved))
    got = client.get("/api/prefs", headers=AUTH).json()
    assert got["lang"] == "ko" and got["tz"] == tz


def test_report_in_the_chosen_zone(client, monkeypatch):  # noqa: F811
    make_case(client)
    seen = {}
    real = Case.report

    def report(self, fmt, **kw):
        seen.update(kw["options"])
        return real(self, fmt, **kw)
    monkeypatch.setattr(Case, "report", report)
    r = client.post(f"{BASE}/report", headers=AUTH, json={"format": "md", "options": {"tz": "Asia/Seoul"}})
    assert r.status_code == 200 and seen["tz"] == "Asia/Seoul"
    bad = {"format": "md", "options": {"tz": "../x"}}
    assert client.post(f"{BASE}/report", headers=AUTH, json=bad).status_code == 422


def test_guides_of_the_system(client, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setattr(srv, "DOCS", tmp_path)
    assert client.get("/api/docs", headers=AUTH).json() == []
    (tmp_path / "GUIDE.ko.html").write_text("<h1>설명서</h1>")
    (tmp_path / "INSTALL.en.html").write_text("<h1>install</h1>")
    (tmp_path / "INSTALL.ko.html").write_text("<h1>설치</h1>")
    assert client.get("/api/docs?lang=ko", headers=AUTH).json() == ["GUIDE", "INSTALL"]
    r = client.get("/api/docs/INSTALL/view?lang=ko", headers=AUTH)
    assert "설치" in r.text and r.headers["content-security-policy"] == FRAME_CSP
    assert "설명서" in client.get("/api/docs/GUIDE/view?lang=en", headers=AUTH).text     # better than none
    assert client.get("/api/docs/INSTALL/view").status_code == 401
    for name in srv.DOC_NAMES:      # each one may be shown in the frame, or the page stays white
        (tmp_path / f"{name}.ko.html").write_text("<h1>x</h1>")
        r = client.get(f"/api/docs/{name}/view?lang=ko", headers=AUTH)
        assert r.status_code == 200 and r.headers["x-frame-options"] == "SAMEORIGIN", name
    for bad in ("SECRET", "..%2fGUIDE", "guide"):
        assert client.get(f"/api/docs/{bad}/view", headers=AUTH).status_code == 404


# ----------------------------------------------------------------------------- U1
def test_the_question_before_a_page_is_opened(tmp_path: Path):
    f = tmp_path / "net-mode"
    assert shell.net_mode(f) == "unknown"
    f.write_text("tor\n")
    assert shell.net_mode(f) == "tor"
    f.write_text("odd")
    assert shell.net_mode(f) == "unknown"
    ask_ = lambda lang, mode: shell.link_question("https://example.com/", lang, mode)  # noqa: E731
    assert "Tor를 쓰지 않아요" in ask_("ko", "tor")[1] and "does not use Tor" in ask_("en", "tor")[1]
    assert "열 수 없어요" in ask_("ko", "tor-strict")[0] and "Tor" not in ask_("ko", "direct")[1]
    for text in (shell.LINK_TEXT, shell.BACKEND_TEXT):
        assert set(text["en"]) == set(text["ko"])
