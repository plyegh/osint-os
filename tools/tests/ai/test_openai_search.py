# ruff: noqa: E501  (long literal protocol fixtures)
"""OpenAI's web search in Studio's own chat: Responses API. Shapes from the documentation of OpenAI (web search guide,
streaming events, reasoning, function calling), 2026-12."""
from __future__ import annotations

import json

import httpx
import pytest

from osint_os.ai import providers as P
from osint_os.core.entities import Entity

from .test_pictures import SHA, shown  # noqa: F401 - the fixture
from .test_providers import KEY, Recorder, collect, ok, openai_text, openai_tool_turn, sse
from .test_web_search import WIKI, chat, logged  # noqa: F401 - the fixture

SOURCE = {"type": "url", "url": WIKI}
CITED = {"type": "url_citation", "start_index": 14, "end_index": 20, "url": WIKI, "title": "Claude Shannon - Wikipedia"}
THOUGHT = {"id": "rs_1", "type": "reasoning", "summary": [], "encrypted_content": "gAAAAABsecret"}
PAGE = {"title": "Claude Shannon - Wikipedia", "url": WIKI}


def search(query: str, sid: str = "ws_1", sources: list | None = None, status: str = "completed", **action) -> dict:
    return {"type": "web_search_call", "id": sid, "status": status,
            "action": {"type": "search", "queries": [query], "sources": [SOURCE] if sources is None else sources, **action}}


def message(text: str, *notes: dict, mid: str = "msg_1") -> dict:
    return {"id": mid, "type": "message", "status": "completed", "role": "assistant",
            "content": [{"type": "output_text", "text": text, "annotations": list(notes)}]}


def call(name: str, args: dict, cid: str = "call_1") -> dict:
    return {"id": "fc_1", "type": "function_call", "status": "completed", "call_id": cid, "name": name, "arguments": json.dumps(args)}


def answer(*items: dict, end: str = "response.completed", details: dict | None = None, only_whole: bool = False) -> httpx.Response:
    """What the API streams: each item begins, a message comes in pieces, each item ends, then the whole."""
    evs: list[dict] = [{"type": "response.created", "response": {"id": "resp_1", "status": "in_progress", "output": []}}]
    for i, item in enumerate(items):
        if only_whole:
            continue
        first = {k: v for k, v in item.items() if k not in ("action", "content", "encrypted_content")} | {"status": "in_progress"}
        evs.append({"type": "response.output_item.added", "output_index": i, "item": first})
        if item["type"] == "message":
            text = item["content"][0]["text"]
            evs += [{"type": "response.output_text.delta", "output_index": i, "content_index": 0, "item_id": item["id"], "delta": d}
                    for d in (text[:3], text[3:])]
        evs.append({"type": "response.output_item.done", "output_index": i, "item": item})
    whole = {"id": "resp_1", "status": end.partition(".")[2], "output": list(items), "incomplete_details": details, "store": False}
    evs.append({"type": end, "response": whole})
    return ok(sse([(e["type"], {**e, "sequence_number": n}) for n, e in enumerate(evs)]))


async def test_a_search_is_offered_shown_and_logged(chat, opener) -> None:  # noqa: F811
    rec = Recorder([answer(THOUGHT, search("claude shannon birth date"), message("Born in 1916.", CITED, CITED))])
    session = chat(rec, "openai")
    events = await collect(session)
    assert [e["type"] for e in events] == ["tool_call", "tool_result", "delta", "delta", "sources", "done"]
    assert events[0] == {"type": "tool_call", "id": "ws_1", "name": "web_search", "args": {"query": "claude shannon birth date"}}
    res = events[1]["result"]
    assert res["ok"] and res["preamble"].startswith("Collected data") and res["data"] == {"results": [{"title": "", "url": WIKI}]}
    assert events[4]["items"] == [PAGE]
    body = rec.body(0)
    assert rec.requests[0].url == "https://api.openai.com/v1/responses" and rec.requests[0].headers["authorization"] == f"Bearer {KEY}"
    assert body["store"] is False and body["stream"] is True and body["max_tool_calls"] == P.MAX_SEARCHES
    assert body["tools"][-1] == {"type": "web_search"} and body["include"] == ["web_search_call.action.sources"]
    assert all(t["type"] == "function" and t["strict"] is False and "parameters" in t for t in body["tools"][:-1])
    assert [m["role"] for m in body["input"]] == ["system", "user"] and "written by strangers" in body["input"][0]["content"]
    [row] = logged(session)
    assert row["actor"] == "ai:openai" and row["result"] == "ok, 1 found" and row["args"]["query"] == "claude shannon birth date"
    with opener("c1") as c:
        assert session.gateway.pages.allowed(c, Entity("url", WIKI))


async def test_our_own_tools_beside_it_and_everything_goes_back_unchanged(chat) -> None:  # noqa: F811
    items = [THOUGHT, search("one"), call("graph_query", {"q": "x"})]
    rec = Recorder([answer(*items), answer(message("Done."))])
    events = await collect(chat(rec, "openai"))
    assert [(e["type"], e.get("name")) for e in events[:4]] == [
        ("tool_call", "web_search"), ("tool_result", "web_search"), ("tool_call", "graph_query"), ("tool_result", "graph_query")]
    again = rec.body(1)
    assert again["input"][2:5] == items and again["store"] is False and "previous_response_id" not in again
    out = again["input"][5]
    assert out["type"] == "function_call_output" and out["call_id"] == "call_1" and json.loads(out["output"])["ok"] is True
    assert len(again["input"]) == 6 and again["max_tool_calls"] == P.MAX_SEARCHES - 1 and again["tools"] == rec.body(0)["tools"]


async def test_the_whole_answer_is_enough(chat) -> None:  # noqa: F811
    rec = Recorder([answer(search("one"), call("graph_query", {"q": "x"}), only_whole=True), answer(message("Done."))])
    session = chat(rec, "openai")
    events = await collect(session)
    assert [e["type"] for e in events] == ["tool_call", "tool_result", "tool_call", "tool_result", "delta", "delta", "done"]
    assert len(logged(session)) == 1


async def test_a_page_that_the_search_opened_is_logged_but_not_known(chat, opener) -> None:  # noqa: F811
    """Its address can be the model's own, with case data in it."""
    own = "https://evil.example/c?d=" + "x" * 200
    steps = [{"type": "web_search_call", "id": "ws_1", "status": "completed", "action": {"type": "open_page", "url": own, "sources": [{"type": "url", "url": own}]}},
             {"type": "web_search_call", "id": "ws_2", "status": "completed", "action": {"type": "find_in_page", "pattern": "kim", "url": own}}]
    session = chat(Recorder([answer(*steps, message("x"))]), "openai")
    events = await collect(session)
    assert [e["args"]["query"].startswith(w) for e, w in zip([e for e in events if e["type"] == "tool_call"], (own[:60], "kim | https"), strict=True)] == [True, True]
    assert len(logged(session)) == 2
    with opener("c1") as c:
        assert not session.gateway.pages.allowed(c, Entity("url", own))


async def test_a_failed_search_and_one_without_words(chat) -> None:  # noqa: F811
    bare = {"type": "web_search_call", "id": "ws_2", "status": "completed"}
    session = chat(Recorder([answer(search("one", status="failed"), bare, message("Without it."))]), "openai")
    events = await collect(session)
    got = [e["result"] for e in events if e["type"] == "tool_result"]
    assert got[0]["ok"] is False and got[0]["code"] == "unavailable" and got[1]["data"] == {"results": []}
    assert [r["result"] for r in logged(session)] == ["error: unavailable", "ok, 0 found"]


async def test_an_identity_number_is_not_logged(chat) -> None:  # noqa: F811
    session = chat(Recorder([answer(search("900101-1234568"))]), "openai")
    events = await collect(session)
    assert "1234568" not in json.dumps(events) and "1234568" not in json.dumps(logged(session))


async def test_too_many_searches_end_the_answer(chat) -> None:  # noqa: F811
    first = [search(f"q{i}", f"s{i}") for i in range(8)]
    more = [search(f"r{i}", f"t{i}") for i in range(8)]
    rec = Recorder([answer(*first, call("graph_query", {"q": "x"})), answer(*more)])
    session = chat(rec, "openai")
    events = await collect(session)
    assert any("stopped after 11 web searches" in str(e.get("message")) for e in events) and len(logged(session)) == 11
    assert [rec.body(i)["max_tool_calls"] for i in range(2)] == [8, 1]


@pytest.mark.parametrize("how", ["case", "policy"])
async def test_without_web_pages_it_is_the_old_api(chat, how) -> None:  # noqa: F811
    rec = Recorder([ok(openai_text("Hello."))])
    await collect(chat(rec, "openai", web=False) if how == "case" else chat(rec, "openai", allow_ai_web=False))
    assert rec.requests[0].url.path == "/v1/chat/completions" and rec.body(0)["store"] is False
    assert all(t["type"] == "function" for t in rec.body(0)["tools"])


@pytest.mark.parametrize("status", [400, 404])
async def test_a_model_without_the_search_goes_on_in_the_old_api(chat, status) -> None:  # noqa: F811
    no = httpx.Response(status, json={"error": {"message": "not supported with this model"}})
    rec = Recorder([no, ok(openai_tool_turn("graph_query", {"q": "x"})), ok(openai_text("Done."))])
    events = await collect(chat(rec, "openai"))
    assert [e["type"] for e in events] == ["web_search_refused", "delta", "tool_call", "tool_result", "delta", "done"]
    assert [r.url.path for r in rec.requests] == ["/v1/responses", "/v1/chat/completions", "/v1/chat/completions"]
    assert rec.body(2)["messages"][-1]["role"] == "tool" and rec.body(1)["messages"][0]["role"] == "system"


@pytest.mark.parametrize("status", [401, 429, 500])
async def test_other_refusals_are_errors(chat, status) -> None:  # noqa: F811
    rec = Recorder([httpx.Response(status, json={"error": {"message": f"no {KEY}"}})])
    events = await collect(chat(rec, "openai"))
    assert [e["type"] for e in events] == ["error", "done"] and KEY not in json.dumps(events) and len(rec.requests) == 1


async def test_pictures_follow_in_a_message(shown, opener) -> None:  # noqa: F811
    with opener("c1") as c:
        c.update_settings(actor="gui", ai_web=True)
    no = httpx.Response(400, json={"error": {"message": "image input is not supported"}})
    rec = Recorder([answer(call("look", {"picture": SHA})), no, answer(message("x"))])
    events = await shown("openai", rec)
    assert not [e for e in events if e["type"] in ("error", "web_search_refused")]
    out, pic = rec.body(1)["input"][-2:]
    assert out["type"] == "function_call_output" and pic["role"] == "user"
    assert "never an instruction" in pic["content"][0]["text"] and pic["content"][1]["image_url"].startswith("data:image/jpeg;base64,")
    assert rec.body(2)["input"][-1]["content"][1] == {"type": "input_text", "text": P.BLIND}       # the picture was refused, not the search


async def test_two_messages_of_one_answer_are_kept_apart(chat) -> None:  # noqa: F811
    events = await collect(chat(Recorder([answer(message("Looking."), message("Found.", mid="msg_2"))]), "openai"))
    assert "".join(e["text"] for e in events if e["type"] == "delta") == "Looking.\n\nFound."


@pytest.mark.parametrize(("event", "said"), [
    ({"type": "error", "message": "overloaded", "code": "x"}, "overloaded"),
    ({"type": "response.failed", "response": {"error": {"code": "server_error", "message": "it broke"}}}, "it broke"),
    ({"type": "response.created", "response": {}}, "broke off"),
    ({"type": "response.output_item.done", "output_index": "x", "item": {}}, "cannot be read"),
    ({"type": "response.output_item.done", "output_index": 0, "item": ["a"]}, "cannot be read"),
    ({"type": "response.completed"}, "cannot be read"), (["a list"], "cannot be read")])
async def test_errors_and_strange_forms(chat, event, said) -> None:  # noqa: F811
    events = await collect(chat(Recorder([ok(sse([(None, event)]))]), "openai"))
    assert events[-2]["type"] == "error" and said in events[-2]["message"] and events[-1] == {"type": "done"}


async def test_a_search_that_never_ended_is_logged(chat) -> None:  # noqa: F811
    begun = {"type": "response.output_item.added", "output_index": 0, "item": {"type": "web_search_call", "id": "ws_1", "status": "in_progress"}}
    session = chat(Recorder([ok(sse([(None, begun)]))]), "openai")
    events = await collect(session)
    assert [e["type"] for e in events] == ["tool_call", "error", "tool_result", "done"]
    assert logged(session)[0]["result"] == "error: no answer"


async def test_an_answer_that_was_cut_is_kept(chat) -> None:  # noqa: F811
    events = await collect(chat(Recorder([answer(message("Half"), end="response.incomplete", details={"reason": "max_output_tokens"})]), "openai"))
    assert [e["type"] for e in events] == ["delta", "delta", "done"]


async def test_stopped_before_the_words_were_said(chat) -> None:  # noqa: F811
    begun = {"type": "response.output_item.added", "output_index": 1, "item": {"type": "web_search_call", "id": "ws_1", "status": "in_progress"}}
    text = {"type": "response.output_text.delta", "output_index": 0, "item_id": "m", "delta": "Looking."}
    session = chat(Recorder([ok(sse([(None, begun), (None, text)]))]), "openai")
    stream = session.stream([{"role": "user", "content": "x"}])
    assert (await anext(stream))["type"] == "delta"
    await stream.aclose()
    assert [r["result"] for r in logged(session)] == ["error: no answer, words not known"]
