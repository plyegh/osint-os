"""1.2.0: the conclusions of an AI, read in one place."""
from __future__ import annotations

import asyncio

from fastapi.testclient import TestClient

from osint_os import api
from osint_os.ai.policy import Policy, PolicyGateway

from .test_server import AUTH, make_case
from .test_server import client as client  # a fixture
from .test_server import static_dir as static_dir

URL = "/api/cases/acme/ai-notes"


def test_ai_notes(client: TestClient) -> None:
    make_case(client)
    for value in ("a.example", "b.example", "c.example"):
        client.post("/api/cases/acme/entities", headers=AUTH, json={"type": "domain", "value": value})
    nothing = {"total": 0, "items": [], "someone_else": [], "refused": [], "summary_at": 0}
    assert client.get(URL, headers=AUTH).json() == nothing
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


def ask(tool: str, actor: str = "mcp:claude", policy: Policy | None = None, **args: object) -> str:
    """A real call through the gateway: the code of its refusal is what ``refused`` looks for."""
    gate = PolicyGateway(policy or Policy(), case_opener=api.open_case)
    return asyncio.run(gate.call(actor, tool, {"case": "acme", **args})).get("code", "")


def refused(client: TestClient) -> list[str]:
    return client.get(URL + "?limit=1", headers=AUTH).json()["refused"]


def allow(client: TestClient, **settings: bool) -> None:
    assert client.patch("/api/cases/acme", headers=AUTH, json=settings).status_code == 200


def test_refused_settings(client: TestClient) -> None:
    make_case(client)
    allow(client, allow_external_llm=True)
    assert refused(client) == []
    assert ask("look", "ai:xai", picture="image:x.png") == "ai_images_off"
    assert refused(client) == []                    # the chat of Studio asks by itself
    assert ask("look", picture="image:x.png") == "ai_images_off"
    assert refused(client) == ["ai_images"]
    assert ask("open_page", urls=["https://a.example/"]) == "ai_web_off"
    assert refused(client) == ["ai_images", "ai_web"]
    allow(client, ai_images=True)
    assert refused(client) == ["ai_web"]
    allow(client, ai_images=False)                  # turned off on purpose: not asked again for the old call
    assert refused(client) == ["ai_web"]
    with api.open_case("acme") as case:             # an AI cannot clear the note
        try:
            case.update_settings(actor="mcp:claude", ai_web=True)
        except PermissionError:
            pass
    assert refused(client) == ["ai_web"]


def test_refusals_of_older_versions_have_words_only(client: TestClient) -> None:
    make_case(client)
    def row(result: str, **more: str) -> None:
        with api.open_case("acme") as case:
            case.audit_event("mcp:claude", "ai.tool", {"tool": "look", "args": {}, **more}, result)
    words = "denied: look: this case does not let an AI see its pictures. Ask"
    row(words, code="ai_images_forbidden")
    row("denied: something else")
    assert refused(client) == []
    row(words)
    assert refused(client) == ["ai_images"]
    row("denied: other words", code="ai_web_off")
    assert refused(client) == ["ai_images", "ai_web"]


def test_refused_by_the_administrator_or_long_ago_is_not_offered(client: TestClient, monkeypatch) -> None:
    make_case(client)
    allow(client, allow_external_llm=True)
    assert ask("look", policy=Policy(allow_ai_images=False), picture="image:x.png") == "ai_images_forbidden"
    assert refused(client) == []
    assert ask("look", picture="image:x.png") == "ai_images_off"
    monkeypatch.setattr("osint_os.studio.server.REFUSED_FOR", 0.0)
    assert refused(client) == []


def test_ai_summary(client: TestClient) -> None:
    make_case(client)
    url = "/api/cases/acme/ai-summary"
    assert client.get(url, headers=AUTH).json() == {"summary": None, "earlier": []}
    with api.open_case("acme") as case:
        case.write_ai_summary("old", [], actor="mcp:claude")
        case.write_ai_summary("# T\nsee https://a.example/", ["https://b.example/"], actor="ai:xai")
        at = case.ai_summary()["ts"]
    got = client.get(url, headers=AUTH).json()
    assert got["summary"] == {"actor": "ai:xai", "ts": at, "sources": ["https://b.example/"], "blocks": [
        {"kind": "heading", "level": 1, "spans": [{"text": "T"}]},
        {"kind": "text", "lines": [[{"text": "see "}, {"url": "https://a.example/"}]]}]}
    assert [(x["actor"], sorted(x)) for x in got["earlier"]] == [("mcp:claude", ["actor", "ts"])]
    [old] = client.get(url + "?earlier=true", headers=AUTH).json()["earlier"]
    assert old["blocks"] == [{"kind": "text", "lines": [[{"text": "old"}]]}] and old["sources"] == []
    notes = client.get(URL + "?limit=1", headers=AUTH).json()
    assert notes["summary_at"] == at and notes["total"] == 0
    assert client.get(url).status_code == client.delete(url).status_code == 401
    assert client.get("/api/cases/none/ai-summary", headers=AUTH).status_code == 404
    assert client.delete(url, headers=AUTH).status_code == 204
    assert client.get(url, headers=AUTH).json()["summary"] is None
    assert client.get(URL, headers=AUTH).json()["summary_at"] == 0


def test_a_description_of_an_ai_is_named_as_such(client: TestClient) -> None:
    """2.0.0: Studio marks it until the investigator writes another one."""
    api.create_case("by-ai", description="made up", allow_external_llm=True, actor="mcp:claude").close()
    def said() -> list[str]:
        rows = {c["name"]: c["description_by"] for c in client.get("/api/cases", headers=AUTH).json()}
        return [rows["by-ai"], client.get("/api/cases/by-ai", headers=AUTH).json()["description_by"]]
    assert said() == ["mcp:claude"] * 2
    client.patch("/api/cases/by-ai", headers=AUTH, json={"description": "made up", "title": "New"})
    assert said() == ["mcp:claude"] * 2
    client.patch("/api/cases/by-ai", headers=AUTH, json={"description": "mine"})
    assert said() == [""] * 2
