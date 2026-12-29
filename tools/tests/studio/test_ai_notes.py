"""1.2.0: the conclusions of an AI, read in one place."""
from __future__ import annotations

from fastapi.testclient import TestClient

from osint_os import api

from .test_server import AUTH, make_case
from .test_server import client as client  # a fixture
from .test_server import static_dir as static_dir

URL = "/api/cases/acme/ai-notes"


def test_ai_notes(client: TestClient) -> None:
    make_case(client)
    for value in ("a.example", "b.example", "c.example"):
        client.post("/api/cases/acme/entities", headers=AUTH, json={"type": "domain", "value": value})
    assert client.get(URL, headers=AUTH).json() == {"total": 0, "items": [], "someone_else": []}
    case = api.open_case("acme")
    try:
        for about, text, actor in (("a", "[someone_else] x", "gui"), ("a", "[someone_else] 1", "mcp:claude"),
                                   ("a", "[sure] 2", "ai:xai"), ("b", "[someone_else] 3", "mcp:codex"),
                                   ("c", "[someone_else] 4", "imported:mcp:claude"),
                                   ("b", "y" * 15_000, "mcp:claude")):
            case.add_note(f"domain:{about}.example", text, actor)
    finally:
        case.close()
    got = client.get(URL, headers=AUTH).json()
    assert got["total"] == 5 and got["someone_else"] == ["domain:b.example"]
    assert [n["text"][-1] for n in got["items"]] == ["y", "4", "3", "2", "1"]
    assert len(got["items"][0]["text"]) == 8000
    assert set(got["items"][1]) == {"id", "entity_id", "ts", "actor", "text"}
    one = client.get(URL + "?limit=1", headers=AUTH).json()
    assert one["total"] == 5 and len(one["items"]) == 1


def test_ai_notes_limits(client: TestClient) -> None:
    make_case(client)
    assert client.get(URL).status_code == 401
    for limit in (0, 2001, "x"):
        assert client.get(f"{URL}?limit={limit}", headers=AUTH).status_code == 422
    assert client.get("/api/cases/none/ai-notes", headers=AUTH).status_code == 404
    assert client.post(URL, headers=AUTH, json={}).status_code == 404
