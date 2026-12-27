"""0.7.0 routes: guides (G1), tools page and what was found there (G2), report options (G3)."""
from __future__ import annotations

import errno
import sqlite3

import pytest

from osint_os import api
from osint_os.core import guides
from osint_os.core.case import Case

from .test_server import AUTH, client, make_case, static_dir  # noqa: F401

BASE = "/api/cases/acme"
SECRET = "Hidden-Words-9"
ALL = ["summary", "findings", "unchecked", "notes", "changes", "evidence", "method"]


def test_new_routes_need_the_token(client):  # noqa: F811
    make_case(client)
    for method, url in [("GET", "/api/guides"), ("GET", "/api/catalog"), ("GET", f"{BASE}/guides"),
                        ("PUT", f"{BASE}/guides/username/start"), ("POST", f"{BASE}/entities"),
                        ("GET", f"{BASE}/report/draft"), ("PUT", f"{BASE}/report/draft")]:
        assert client.request(method, url).status_code == 401, (method, url)
        assert client.request(method, url, headers={**AUTH, "Host": "evil.example"}).status_code == 421


# ----------------------------------------------------------------------------- guides
@pytest.fixture
def one_guide(monkeypatch):
    words = {"en": "Name", "ko": "이름"}
    steps = [{"id": "start", "title": words, "help": words,
              "action": {"kind": "tools", "group": "people", "q": "x"}},
             {"id": "end", "title": words, "help": words}]
    guide = guides.check({"id": "username", "title": words, "about": words, "start_types": ["username"],
                          "steps": steps}, "username")
    monkeypatch.setattr(guides, "_loaded", lambda: {"username": guide})


def test_guides_in_one_language(client, one_guide):  # noqa: F811
    got = client.get("/api/guides", params={"lang": "ko"}, headers=AUTH).json()
    assert got == [{"id": "username", "title": "이름", "about": "이름", "warning": None,
                    "start_types": ["username"],
                    "steps": [{"id": "start", "title": "이름", "help": "이름",
                               "action": {"kind": "tools", "group": "people", "q": "x"}},
                              {"id": "end", "title": "이름", "help": "이름", "action": None}]}]
    assert client.get("/api/guides", headers=AUTH).json()[0]["title"] == "Name"
    assert client.get("/api/guides?lang=fr", headers=AUTH).status_code == 422


def test_ticks_of_a_guide(client, one_guide):  # noqa: F811
    make_case(client)
    assert client.get(f"{BASE}/guides", headers=AUTH).json() == {}
    url = f"{BASE}/guides/username/start"
    assert client.put(url, headers=AUTH, json={"done": True}).status_code == 204
    tick = client.get(f"{BASE}/guides", headers=AUTH).json()["username"]["start"]
    assert tick["done"] is True and tick["ts"] > 0
    assert client.put(url, headers=AUTH, json={"done": False}).status_code == 204
    assert client.get(f"{BASE}/guides", headers=AUTH).json()["username"]["start"]["done"] is False
    for bad, code in (("username/nothing", 404), ("nothing/start", 404), ("A/b", 400)):
        assert client.put(f"{BASE}/guides/{bad}", headers=AUTH, json={"done": True}).status_code == code
    assert client.put(url, headers=AUTH, json={"done": True, "x": 1}).status_code == 422


# ----------------------------------------------------------------------------- tools page
def test_catalog(client):  # noqa: F811
    got = client.get("/api/catalog", params={"q": "번호판", "limit": 2}, headers=AUTH).json()
    assert set(got) == {"total", "items", "groups", "types", "ignored", "none"}
    assert len(got["items"]) <= 2 <= got["total"]
    assert set(got["items"][0]) == {"id", "name", "url", "description", "category", "subcategory", "kind",
                                    "input_types", "flags", "github", "integration"}
    assert len(got["groups"]) == 10
    some = client.get("/api/catalog", headers=AUTH, params={
        "group": "contact", "free": "true", "no_signup": "true", "kind": "web", "types": "phone,email",
        "offset": 1})
    assert some.status_code == 200 and some.json()["items"]
    assert all({"phone", "email"} & set(i["input_types"]) for i in some.json()["items"])
    for bad in ({"group": SECRET}, {"kind": SECRET}, {"types": f"phone,{SECRET}"}, {"limit": 201},
                {"limit": 0}, {"offset": -1}, {"q": SECRET * 50}):
        r = client.get("/api/catalog", headers=AUTH, params=bad)
        assert r.status_code == 422 and SECRET not in r.text, bad


def test_unreadable_catalog_is_503(client, monkeypatch, tmp_path):  # noqa: F811
    from osint_os import catalog
    monkeypatch.setattr(catalog, "_resolve", lambda path: tmp_path / "gone.json")
    assert client.get("/api/catalog", headers=AUTH).status_code == 503


# ----------------------------------------------------------------------------- what was found elsewhere
def _add(client, **body):  # noqa: F811
    return client.post(f"{BASE}/entities", headers=AUTH, json=body)


def test_found_item(client):  # noqa: F811
    make_case(client)
    r = _add(client, type="phone", value="+82 2-312-3456", note="<b>on the sign</b>", source_url="https://ex.com/a#b")
    assert r.status_code == 201 and r.json() == {"id": "phone:+8223123456"}
    ent = client.get(f"{BASE}/entities/phone:+8223123456", headers=AUTH).json()
    assert ent["trust"] == "analyst" and ent["sources"] == ["input"]
    assert ent["attrs"]["source_url"] == "https://ex.com/a#b"
    assert [n["text"] for n in ent["notes"]] == ["<b>on the sign</b>\nhttps://ex.com/a#b"]
    assert _add(client, type="phone", value="+8223123456", note="again").json() == r.json()
    ent = client.get(f"{BASE}/entities/phone:+8223123456", headers=AUTH).json()
    assert len(ent["notes"]) == 2 and ent["attrs"]["source_url"] == "https://ex.com/a#b"
    actions = [a["action"] for a in client.get(f"{BASE}/audit", headers=AUTH).json()["entries"]]
    assert actions.count("entity.add") == 2 and actions.count("note.add") == 2
    assert client.get(f"{BASE}/runs", headers=AUTH).json()["history"] == []


def test_found_item_that_does_not_fit(client, tmp_path):  # noqa: F811
    make_case(client)
    (tmp_path / "a.jpg").write_bytes(b"x")
    for type_, value in (("email", SECRET), ("ip", SECRET), ("domain", "http://"), ("person", "  "),
                         ("image", str(tmp_path / "a.jpg")), ("file", "/etc/passwd")):
        r = _add(client, type=type_, value=value)
        assert r.status_code == 422 and r.json()["code"] == "bad_value" and r.json()["type"] == type_
        assert SECRET not in r.text and "passwd" not in r.text
    assert _add(client, type=SECRET, value="x").status_code == 422
    assert _add(client, type="person", value="A", trust="analyst").status_code == 422
    assert client.get(f"{BASE}/entities", headers=AUTH).json() == []


@pytest.mark.parametrize("url", [
    f"https://user:{SECRET}@ex.com/", f"https://{SECRET}@ex.com/", "https://@ex.com/", "javascript:alert(1)",
    "file:///etc/passwd", "ftp://ex.com/", "ex.com/a", "https://", "https://ex.com/a b", "https://ex.com/\u202egpj",
    "https://ex.com/\nx", "https://ex.com\\@evil.com/", "https://[::1", "https://ex.com:99999/"])
def test_found_item_with_a_bad_address(client, url):  # noqa: F811
    make_case(client)
    r = _add(client, type="person", value="A Name", source_url=url)
    assert r.status_code == 422 and r.json()["code"] == "bad_source_url" and SECRET not in r.text
    assert client.get(f"{BASE}/entities", headers=AUTH).json() == []


# ----------------------------------------------------------------------------- report
def test_report_draft_and_options(client):  # noqa: F811
    make_case(client)
    empty = {"title": "", "author": "", "summary": "", "sections": ALL, "appendix": [], "mask": [],
             "tz": "UTC"}
    assert client.get(f"{BASE}/report/draft", headers=AUTH).json() == empty
    draft = {"title": "T", "summary": "한 줄\n두 줄", "mask": ["phones"], "sections": ["summary"]}
    assert client.put(f"{BASE}/report/draft", headers=AUTH, json=draft).status_code == 204
    assert client.put(f"{BASE}/report/draft", headers=AUTH, json={"author": "Kim"}).status_code == 204
    saved = {**empty, **draft, "author": "Kim"}
    assert client.get(f"{BASE}/report/draft", headers=AUTH).json() == saved

    def make(**body) -> tuple[dict, str]:
        r = client.post(f"{BASE}/report?lang=ko", headers=AUTH, json=body)
        assert r.status_code == 200, r.text
        return r.json(), client.get(r.json()["url"], headers=AUTH).text

    made, text = make(format="md")
    assert made["masked"] == ["phones"] and "두 줄" in text and "Kim" in text
    # options for one time; what they do not name keeps the value of the draft, so nothing hidden comes back
    made, text = make(format="md", options={"summary": "call +82 2-312-3456 now"})
    assert made["masked"] == ["phones"] and "312-3456" not in text and "두 줄" not in text
    made, text = make(format="html", options={"summary": "call +82 2-312-3456 now", "mask": []})
    assert made["masked"] == [] and "312-3456" in text
    assert client.get(f"{BASE}/report/draft", headers=AUTH).json() == saved
    with api.open_case("acme") as case:
        asked = [a["params"] for a in case.audit() if a["action"] == "report.request"]
    assert sorted(map(str, (a["mask"] for a in asked))) == ["['phones']", "['phones']", "[]"]
    assert "두 줄" not in str(asked)
    long = {"summary": "x" * 60_000}          # longer than other texts may be
    assert client.put(f"{BASE}/report/draft", headers=AUTH, json=long).status_code == 204


def test_bad_report_options_never_echo(client, monkeypatch):  # noqa: F811
    make_case(client)
    many = {"summary": SECRET * 8000}
    for bad in ({"sections": [SECRET]}, {"appendix": [SECRET]}, {"mask": [SECRET]}, {"author": 5},
                {"summary": 5}, {"title": "x" * 121}, {"sections": ALL * 2}, {"theme": 1}, many):
        r = client.post(f"{BASE}/report", headers=AUTH, json={"format": "html", "options": bad})
        assert r.status_code in (413, 422) and SECRET not in r.text, bad
        assert client.put(f"{BASE}/report/draft", headers=AUTH, json=bad).status_code in (413, 422)

    def refuse(self, *a, **kw):
        raise ValueError(SECRET)
    monkeypatch.setattr(Case, "report", refuse)
    r = client.post(f"{BASE}/report", headers=AUTH, json={"format": "html"})
    assert r.status_code == 422 and r.json()["code"] == "bad_options" and SECRET not in r.text


@pytest.mark.parametrize("error", ["disk", "database"])
def test_a_full_disk_is_not_called_a_damaged_case(client, monkeypatch, error):  # noqa: F811
    make_case(client)
    full = sqlite3.OperationalError("database or disk is full")
    full.sqlite_errorcode = sqlite3.SQLITE_FULL

    def refuse(self, *a, **kw):
        raise full if error == "database" else OSError(errno.ENOSPC, "No space left", SECRET)
    monkeypatch.setattr(Case, "save_report_draft", refuse)
    r = client.put(f"{BASE}/report/draft", headers=AUTH, json={"title": "T"})
    want = (507, "no_space") if error == "disk" else (503, "case_unavailable")      # contract 1.0.0, E4
    assert (r.status_code, r.json()["code"]) == want and SECRET not in r.text and "damaged" not in r.text
