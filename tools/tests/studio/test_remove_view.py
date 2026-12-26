"""0.9.0: removing an item, deleting a case, a finished report in a frame, closing the window."""
from __future__ import annotations

import inspect
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from osint_os import api
from osint_os.studio import shell
from osint_os.studio.security import COOKIE_NAME, CSP, FRAME_CSP

from .test_server import AUTH, ORIGIN, make_case
from .test_server import client as client  # a fixture
from .test_server import static_dir as static_dir

ITEM = "/api/cases/acme/entities/domain:example.com"


def add(client: TestClient) -> None:
    make_case(client)
    r = client.post("/api/cases/acme/entities", headers=AUTH, json={"type": "domain", "value": "example.com"})
    assert r.status_code == 201, r.text
    r = client.post("/api/cases/acme/notes/domain:example.com", headers=AUTH, json={"text": "n"})
    assert r.status_code == 201



def test_remove_item(client: TestClient) -> None:
    add(client)
    r = client.delete(ITEM, headers=AUTH)
    assert r.status_code == 200, r.text
    removed = r.json()["removed"]
    assert removed["notes"] == 1 and {"relations", "evidence", "wiped"} <= removed.keys()
    assert client.get(ITEM, headers=AUTH).status_code == 404
    assert client.delete(ITEM, headers=AUTH).status_code == 404
    log = client.get("/api/cases/acme/audit", headers=AUTH).json()
    assert log["verify"]["ok"]
    assert any(e["action"] == "entity.remove" and e["actor"] == "gui" for e in log["entries"])


def test_busy_case_keeps_everything(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from osint_os.core.errors import CaseBusy

    add(client)

    def busy(*_a: object, **_k: object) -> None:
        raise CaseBusy("a run is going on")

    with monkeypatch.context() as m:
        m.setattr("osint_os.core.removal._no_run", busy)
        for url, kw in ((ITEM, {}), ("/api/cases/acme", {"json": {"confirm": "acme"}})):
            r = client.request("DELETE", url, headers=AUTH, **kw)
            assert (r.status_code, r.json()["code"]) == (409, "run_active")
    assert client.get(ITEM, headers=AUTH).status_code == 200


@pytest.mark.parametrize("body", [
    {"confirm": "Acme"}, {"confirm": ""}, {"confirm": "acme "}, {}, {"confirm": "acme", "x": 1}, None])
def test_delete_case_needs_the_name(client: TestClient, body: dict | None) -> None:
    make_case(client)
    assert client.request("DELETE", "/api/cases/acme", headers=AUTH, json=body).status_code == 422
    assert client.get("/api/cases/acme", headers=AUTH).status_code == 200


def test_delete_case(client: TestClient) -> None:
    add(client)
    make_case(client, "other")
    folder = api.cases_root() / "acme"
    assert folder.is_dir()
    r = client.request("DELETE", "/api/cases/acme", headers=AUTH, json={"confirm": "acme"})
    assert r.status_code == 204
    assert not folder.exists()
    assert [c["name"] for c in client.get("/api/cases", headers=AUTH).json()] == ["other"]
    r = client.request("DELETE", "/api/cases/acme", headers=AUTH, json={"confirm": "acme"})
    assert r.status_code == 404


def test_delete_never_follows_a_link(client: TestClient, tmp_path: Path) -> None:
    make_case(client)
    (api.cases_root() / "link").symlink_to(api.cases_root() / "acme")
    r = client.request("DELETE", "/api/cases/link", headers=AUTH, json={"confirm": "link"})
    assert r.status_code == 404
    assert client.get("/api/cases/acme", headers=AUTH).status_code == 200


@pytest.mark.parametrize("url", ["/api/cases/acme", ITEM])
def test_guards_are_those_of_the_other_mutations(client: TestClient, url: str) -> None:
    add(client)
    body = {"confirm": "acme"}
    assert client.request("DELETE", url, json=body).status_code == 401
    code = client.post("/api/session/bootstrap", headers=AUTH).json()["code"]
    client.post("/auth/exchange", json={"code": code}, headers={"Origin": ORIGIN})
    assert client.cookies.get(COOKIE_NAME)
    assert client.request("DELETE", url, json=body).status_code == 403      # no X-OSINT-Studio
    for bad in ({"Origin": "http://evil.example"}, {"Sec-Fetch-Site": "cross-site"}):
        r = client.request("DELETE", url, json=body, headers={"X-OSINT-Studio": "1", **bad})
        assert r.status_code == 403
    r = client.request("DELETE", url, json=body, headers={**AUTH, "Host": "evil.example"})
    assert r.status_code == 421
    assert client.get(ITEM, headers=AUTH).status_code == 200


def test_the_ai_gateway_offers_neither() -> None:
    import osint_os.ai as ai

    for p in Path(inspect.getfile(ai)).parent.rglob("*.py"):
        assert not re.search(r"remove_entity|delete_case|entity\.remove", p.read_text(encoding="utf-8")), p


def _directives(csp: str) -> dict[str, str]:
    return {d.split()[0]: " ".join(d.split()[1:]) for d in csp.split("; ")}


def test_report_view_is_confined(client: TestClient) -> None:
    add(client)
    evil = {"text": "<script>alert(1)</script>"}
    assert client.post("/api/cases/acme/notes/domain:example.com", headers=AUTH, json=evil).status_code == 201
    made = client.post("/api/cases/acme/report", headers=AUTH, json={"format": "html"}).json()
    r = client.get(made["url"] + "/view", headers=AUTH)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert "<script" not in r.text.lower()
    d = _directives(r.headers["content-security-policy"])
    assert d["default-src"] == "'none'" and d["sandbox"] == "" and d["frame-ancestors"] == "'self'"
    assert "script-src" not in d and "connect-src" not in d \
        and d["form-action"] == "'none'" and d["img-src"] == "data:"
    assert r.headers["x-frame-options"] == "SAMEORIGIN" and r.headers["x-content-type-options"] == "nosniff"
    assert len(r.headers.get_list("content-security-policy")) == 1
    assert client.get(made["url"] + "/view").status_code == 401
    # only this address: the page itself and the file to save keep their headers
    for url in ("/", made["url"]):
        h = client.get(url, headers=AUTH).headers
        assert h["content-security-policy"] == CSP != FRAME_CSP and h["x-frame-options"] == "DENY"


def test_report_view_formats(client: TestClient) -> None:
    make_case(client)
    urls = {f: client.post("/api/cases/acme/report", headers=AUTH, json={"format": f}).json()["url"]
            for f in ("md", "json")}
    assert client.get(urls["md"] + "/view", headers=AUTH).headers["content-type"].startswith("text/plain")
    assert client.get(urls["json"] + "/view", headers=AUTH).status_code == 404
    secret = api.cases_root() / "secret.html"
    secret.write_text("x")
    (api.cases_root() / "acme" / "reports" / "l.html").symlink_to(secret)
    for bad in ("l.html", "..%2f..%2fsecret.html", "%2e%2e%2fsecret.html"):
        assert client.get(f"/api/cases/acme/reports/{bad}/view", headers=AUTH).status_code in (400, 404)


ORIGIN_ = "http://127.0.0.1:4321"


@pytest.mark.parametrize(("path", "yes"), [
    ("/api/cases/a/evidence/" + "a" * 64, True), ("/api/cases/a/reports/r.html", True),
    ("/api/cases/a/exports/x.zip", True), ("/api/cases/a/reports/r.html/view", False),
    ("/api/cases/a/evidence/" + "a" * 64 + "/verify", False), ("/", False), ("/auth", False)])
def test_download_addresses(path: str, yes: bool) -> None:
    assert shell.is_download(ORIGIN_ + path, ORIGIN_) is yes
    assert not shell.is_download("http://127.0.0.1:1" + path, ORIGIN_)


def test_close_text_in_both_languages() -> None:
    assert shell.CLOSE_TEXT.keys() == shell.DIALOG_TEXT.keys()
    assert len({frozenset(v) for v in shell.CLOSE_TEXT.values()}) == 1

