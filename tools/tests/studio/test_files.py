"""Studio "add file": streamed copy into the case, names, limits, audit, no overwrite."""
from __future__ import annotations

import hashlib
import stat
from pathlib import Path

import pytest

from osint_os import api
from osint_os.studio import server as srv
from osint_os.studio.security import Auth

from .test_server import AUTH, HOST, ORIGIN, REGISTRY, TOKEN, client, make_case, static_dir  # noqa: F401

RAW = {**AUTH, "Content-Type": "application/octet-stream"}


def post(c, data, name="a.jpg", case="acme", headers=RAW):
    return c.post(f"/api/cases/{case}/files", params={"name": name}, content=data, headers=headers)


def test_add_file(client):  # noqa: F811
    make_case(client)
    data = b"\xff\xd8\xff" + b"x" * 200_000          # larger than the JSON body limit of the fixture
    r = post(client, data, "사건 자료 (1).JPG")
    assert r.status_code == 201, r.text
    body = r.json()
    p = Path(body["input"])
    assert p.read_bytes() == data and body["name"] == "사건 자료 (1).JPG" and body["type"] == "image"
    assert body["sha256"] == hashlib.sha256(data).hexdigest() and body["size"] == len(data)
    assert stat.S_IMODE(p.stat().st_mode) == 0o600 and stat.S_IMODE(p.parent.stat().st_mode) == 0o700
    with_audit = client.get("/api/cases/acme/audit", headers=AUTH).text
    assert "file.add" in with_audit and body["sha256"] in with_audit
    # same name again: kept next to the first one, never overwritten
    again = post(client, b"other", "사건 자료 (1).JPG").json()
    assert again["name"] == "사건 자료 (1) (2).JPG" and p.read_bytes() == data
    assert not [f for f in p.parent.iterdir() if f.name.startswith(".tmp-")]


def test_add_file_refusals(client, static_dir, monkeypatch):  # noqa: F811
    make_case(client)
    assert post(client, b"x", headers={}).status_code == 401
    assert post(client, b"x", case="nope").status_code == 404
    assert post(client, b"").status_code == 400
    assert client.post("/api/cases/acme/files", params={"name": "a"}, headers=RAW,
                       content=iter([b"x"])).status_code == 411
    # only this path gets the larger limit
    big = b"x" * 70_000
    assert client.post("/api/cases/acme/runs", headers=RAW, content=big).status_code == 413
    assert client.post("/api/cases/acme/files/x", headers=RAW, content=big).status_code == 413
    app = srv.create_app(Auth(TOKEN), host=HOST, registry=REGISTRY, native_confirm="never",
                         static_dir=static_dir, max_upload=1000)
    from fastapi.testclient import TestClient
    with TestClient(app, base_url=ORIGIN) as small:
        assert post(small, b"x" * 1001).status_code == 413
        monkeypatch.setattr(srv, "UPLOAD_RESERVE", 1 << 62)
        assert post(small, b"x").status_code == 507
    root = api.cases_root() / "acme" / "files"
    assert not root.exists() or not list(root.iterdir())


def test_symlinked_files_dir_refused(client, tmp_path):  # noqa: F811
    make_case(client)
    out = tmp_path / "outside"
    out.mkdir()
    (api.cases_root() / "acme" / "files").symlink_to(out)
    assert post(client, b"x").status_code == 403
    assert not list(out.iterdir())


@pytest.mark.parametrize(("raw", "want"), [
    ("../../etc/passwd", "passwd"), ("C:\\Users\\x\\보고서.pdf", "보고서.pdf"), ("..", "file"), ("", "file"),
    (".bashrc", "bashrc"), ("-rf.txt", "rf.txt"), ("a\x00b\n<c>.png", "a_b__c_.png"),
    ("x\u202egnp.exe", "x_gnp.exe"), ("a/b/", "file"), ("n.", "n")])
def test_upload_name(raw, want):
    assert srv.upload_name(raw) == want


def test_upload_name_length():
    n = srv.upload_name("가" * 400 + ".jpeg")
    assert n.endswith(".jpeg") and len(n.encode()) < 200
