"""Studio: collection-source API key endpoints (/api/sources/keys). core.secrets_store is faked."""
from __future__ import annotations

import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from osint_os.core import secrets_store
from osint_os.studio import server as srv
from osint_os.studio.security import Auth

TOKEN = "cd" * 32
HOST = "127.0.0.1:8766"
ORIGIN = f"http://{HOST}"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
SECRET = "ghp_TOPSECRETvalue0123456789"


@pytest.fixture
def store(monkeypatch: pytest.MonkeyPatch) -> dict:
    state: dict = {"vault": {}, "fail": None, "calls": []}
    keys = {"github": "GitHub API token", "urlscan": "urlscan.io API key", "otx": "AlienVault OTX key",
            "shodan": "Shodan API key <b>bold</b>"}

    def store_secret(name: str, value: str) -> None:
        state["calls"].append(("store", name))
        if name not in keys:
            raise ValueError(f"unknown secret name {name!r}")
        if state["fail"] == "value" or not value.strip() or " " in value:
            raise ValueError(f"bad value {value!r}")          # must never reach the client
        if state["fail"] == "keyring":
            raise RuntimeError(f"secret-tool exploded while storing {value}")
        state["vault"][name] = value

    def delete_secret(name: str) -> bool:
        state["calls"].append(("delete", name))
        if state["fail"] == "keyring":
            raise RuntimeError("keyring locked")
        return state["vault"].pop(name, None) is not None

    def has_secret(name: str) -> bool:
        if state["fail"] == "keyring":
            raise RuntimeError("keyring locked")
        return name in state["vault"]

    monkeypatch.setattr(secrets_store, "SOURCE_KEYS", keys, raising=False)
    monkeypatch.setattr(secrets_store, "store_secret", store_secret, raising=False)
    monkeypatch.setattr(secrets_store, "delete_secret", delete_secret, raising=False)
    monkeypatch.setattr(secrets_store, "has_secret", has_secret, raising=False)
    monkeypatch.setattr(secrets_store, "keyring_available", lambda: True, raising=False)
    return state


@pytest.fixture
def client(tmp_path: Path):
    d = tmp_path / "static"
    d.mkdir()
    (d / "index.html").write_text("<!doctype html><title>OSINT Studio</title>")
    (d / "auth.html").write_text("<!doctype html><title>auth</title>")
    app = srv.create_app(Auth(TOKEN), host=HOST, registry={}, native_confirm="never", static_dir=d,
                         max_body=64 * 1024)
    with TestClient(app, base_url=ORIGIN) as c:
        yield c


def test_requires_auth(client: TestClient, store: dict) -> None:
    assert client.get("/api/sources/keys").status_code == 401
    assert client.put("/api/sources/keys/github", json={"value": SECRET}).status_code == 401
    assert client.delete("/api/sources/keys/github").status_code == 401
    assert store["calls"] == [] and store["vault"] == {}


def test_list_set_delete_roundtrip(client: TestClient, store: dict) -> None:
    r = client.get("/api/sources/keys", headers=AUTH)
    assert r.status_code == 200
    rows = r.json()
    assert [k["name"] for k in rows] == ["github", "otx", "shodan", "urlscan"]
    assert all(set(k) == {"name", "description", "set"} and k["set"] is False for k in rows)

    r = client.put("/api/sources/keys/github", headers=AUTH, json={"value": SECRET})
    assert r.status_code == 204 and r.content == b""
    assert store["vault"]["github"] == SECRET
    r = client.get("/api/sources/keys", headers=AUTH)
    assert SECRET not in r.text
    assert {k["name"]: k["set"] for k in r.json()}["github"] is True

    assert client.delete("/api/sources/keys/github", headers=AUTH).status_code == 204
    assert "github" not in store["vault"]
    # deleting an unset key is fine (idempotent, like the AI key endpoint)
    assert client.delete("/api/sources/keys/github", headers=AUTH).status_code == 204


@pytest.mark.parametrize("name,status", [("nope", 404), ("GitHub", 400), ("..", 400), ("a b", 400),
                                         ("x" * 65, 400), ("-github", 400)])
def test_unknown_or_invalid_names_rejected(client: TestClient, store: dict, name: str, status: int) -> None:
    r = client.put(f"/api/sources/keys/{name}", headers=AUTH, json={"value": SECRET})
    assert r.status_code in (status, 404), r.text
    assert client.delete(f"/api/sources/keys/{name}", headers=AUTH).status_code in (status, 404)
    assert store["calls"] == []


def test_traversal_paths_never_reach_store(client: TestClient, store: dict) -> None:
    for url in ("/api/sources/keys/../../ai/keys/openai", "/api/sources/keys/github/x",
                "/api/sources/keys/%2e%2e"):
        assert client.put(url, headers=AUTH, json={"value": SECRET}).status_code in (400, 404, 405)
    assert store["calls"] == []


def test_body_validation_never_echoes_value(client: TestClient, store: dict) -> None:
    for body in ({"value": ""}, {"value": SECRET + "x" * 5000}, {"value": SECRET, "extra": 1},
                 {"key": SECRET}, {"value": 12345}):
        r = client.put("/api/sources/keys/github", headers=AUTH, json=body)
        assert r.status_code == 422, body
        assert SECRET not in r.text and "xxxxxxxx" not in r.text and "12345" not in r.text
        assert all(set(d) == {"type", "loc", "msg"} for d in r.json()["detail"])
    assert store["calls"] == []


def test_store_errors_mapped_without_value(client: TestClient, store: dict) -> None:
    store["fail"] = "value"
    r = client.put("/api/sources/keys/github", headers=AUTH, json={"value": SECRET})
    assert r.status_code == 400 and SECRET not in r.text and "key rejected" in r.json()["detail"]
    store["fail"] = "keyring"
    r = client.put("/api/sources/keys/github", headers=AUTH, json={"value": SECRET})
    assert r.status_code == 503 and SECRET not in r.text and "keyring" in r.json()["detail"]
    assert client.delete("/api/sources/keys/github", headers=AUTH).status_code == 503
    rows = client.get("/api/sources/keys", headers=AUTH).json()
    assert all(k["set"] is None for k in rows)              # unknown, not "unset"


def test_value_never_logged(client: TestClient, store: dict, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    client.put("/api/sources/keys/github", headers=AUTH, json={"value": SECRET})
    store["fail"] = "keyring"
    client.put("/api/sources/keys/github", headers=AUTH, json={"value": SECRET})
    assert SECRET not in caplog.text


def test_cookie_session_needs_csrf_header_and_origin(client: TestClient, store: dict) -> None:
    code = client.post("/api/session/bootstrap", headers=AUTH).json()["code"]
    assert client.post("/auth/exchange", json={"code": code}, headers={"Origin": ORIGIN}).status_code == 204
    assert client.get("/api/sources/keys").status_code == 200
    assert client.put("/api/sources/keys/github", json={"value": SECRET}).status_code == 403
    assert client.delete("/api/sources/keys/github").status_code == 403
    r = client.put("/api/sources/keys/github", json={"value": SECRET},
                   headers={"X-OSINT-Studio": "1", "Origin": "http://evil.example"})
    assert r.status_code == 403
    assert store["calls"] == []
    r = client.put("/api/sources/keys/github", json={"value": SECRET},
                   headers={"X-OSINT-Studio": "1", "Origin": ORIGIN})
    assert r.status_code == 204 and store["vault"]["github"] == SECRET


def test_wrong_host_rejected(client: TestClient, store: dict) -> None:
    r = client.get("/api/sources/keys", headers={**AUTH, "Host": "evil.example:8766"})
    assert r.status_code == 421


def test_body_limit(client: TestClient, store: dict) -> None:
    r = client.put("/api/sources/keys/github", headers=AUTH, json={"value": "a" * 100_000})
    assert r.status_code == 413
    assert store["calls"] == []


def test_store_missing_interface_is_503(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delattr(secrets_store, "store_secret", raising=False)
    monkeypatch.delattr(secrets_store, "SOURCE_KEYS", raising=False)
    r = client.get("/api/sources/keys", headers=AUTH)
    assert r.status_code == 503 and r.json()["detail"] == "source key store not available"


def test_real_source_key_names_are_all_listed(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every name in the engine's SOURCE_KEYS passes the Studio name check (none silently dropped)."""
    if not hasattr(secrets_store, "SOURCE_KEYS"):
        pytest.skip("core.secrets_store has no SOURCE_KEYS yet")
    monkeypatch.setattr(secrets_store, "has_secret", lambda name: False)
    monkeypatch.setattr(secrets_store, "keyring_available", lambda: True, raising=False)
    rows = client.get("/api/sources/keys", headers=AUTH).json()
    assert [r["name"] for r in rows] == sorted(secrets_store.SOURCE_KEYS)
    assert all(r["set"] is False and r["description"] for r in rows)


def test_no_keyring_reports_unknown(client: TestClient, store: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    store["vault"]["github"] = SECRET
    monkeypatch.setattr(secrets_store, "keyring_available", lambda: False, raising=False)
    rows = client.get("/api/sources/keys", headers=AUTH).json()
    assert all(r["set"] is None for r in rows)
