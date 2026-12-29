# ruff: noqa: E501  (long literal protocol fixtures)
from __future__ import annotations

import gzip
import json
import tracemalloc
import zlib
from pathlib import Path

import httpx
import pytest

from osint_os.ai import providers as P
from osint_os.ai.chat import ChatSession

from .conftest import unwrap

KEY = "sk-test-SECRET-key-123456"


def sse(events: list[tuple[str | None, dict | str]]) -> bytes:
    out = []
    for name, data in events:
        if name:
            out.append(f"event: {name}")
        out.append("data: " + (data if isinstance(data, str) else json.dumps(data)))
        out.append("")
    return ("\n".join(out) + "\n").encode()


class Recorder:
    def __init__(self, responses: list[httpx.Response]) -> None:
        self.responses = list(responses)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.responses.pop(0)

    def body(self, i: int) -> dict:
        return json.loads(self.requests[i].content)


def anthropic_tool_turn(name: str, args: dict, tid: str = "toolu_1") -> bytes:
    js = json.dumps(args)
    return sse([
        ("message_start", {"type": "message_start", "message": {"id": "msg_1", "content": []}}),
        ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                 "delta": {"type": "text_delta", "text": "Looking."}}),
        ("content_block_stop", {"type": "content_block_stop", "index": 0}),
        ("content_block_start", {"type": "content_block_start", "index": 1,
                                 "content_block": {"type": "tool_use", "id": tid, "name": name, "input": {}}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 1,
                                 "delta": {"type": "input_json_delta", "partial_json": js[:5]}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 1,
                                 "delta": {"type": "input_json_delta", "partial_json": js[5:]}}),
        ("content_block_stop", {"type": "content_block_stop", "index": 1}),
        ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use"}}),
        ("message_stop", {"type": "message_stop"}),
    ])


def anthropic_text(text: str) -> bytes:
    return sse([
        ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                 "delta": {"type": "text_delta", "text": text}}),
        ("content_block_stop", {"type": "content_block_stop", "index": 0}),
        ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"}}),
    ])


def openai_tool_turn(name: str, args: dict) -> bytes:
    js = json.dumps(args)
    return sse([
        (None, {"choices": [{"index": 0, "delta": {"role": "assistant", "content": "Checking"}}]}),
        (None, {"choices": [{"index": 0, "delta": {"tool_calls": [
            {"index": 0, "id": "call_1", "type": "function", "function": {"name": name, "arguments": js[:4]}}]}}]}),
        (None, {"choices": [{"index": 0, "delta": {"tool_calls": [
            {"index": 0, "function": {"arguments": js[4:]}}]}, "finish_reason": "tool_calls"}]}),
        (None, "[DONE]"),
    ])


def openai_text(text: str) -> bytes:
    return sse([(None, {"choices": [{"index": 0, "delta": {"content": text}, "finish_reason": "stop"}]}),
                (None, "[DONE]")])


def ok(body: bytes, ctype: str = "text/event-stream") -> httpx.Response:
    return httpx.Response(200, content=body, headers={"content-type": ctype})


async def collect(session: ChatSession, text: str = "What is known about example.com?") -> list[dict]:
    return [ev async for ev in session.stream([{"role": "user", "content": text}])]


@pytest.fixture
def chat(make_gw, make_case, opener):
    make_case("c1")
    gw = make_gw()

    def _make(pid: str, rec: Recorder, **kw) -> ChatSession:
        P.set_provider(pid, enabled=True)
        return ChatSession("c1", pid, gateway=gw, transport=httpx.MockTransport(rec),
                           key_lookup=lambda _p: KEY, case_opener=opener, **kw)
    return _make


# ----------------------------------------------------------------------------- adapters
async def test_anthropic_round_trip(chat) -> None:
    rec = Recorder([ok(anthropic_tool_turn("graph_query", {"q": "example"})), ok(anthropic_text("Done."))])
    events = await collect(chat("anthropic", rec))
    kinds = [e["type"] for e in events]
    assert kinds == ["delta", "tool_call", "tool_result", "delta", "done"]
    assert events[1]["name"] == "graph_query" and events[1]["args"] == {"q": "example"}
    assert events[2]["result"]["ok"] is True
    r0 = rec.requests[0]
    assert str(r0.url) == P.ANTHROPIC_URL
    assert r0.headers["x-api-key"] == KEY and r0.headers["anthropic-version"] == P.ANTHROPIC_VERSION
    b0 = rec.body(0)
    assert b0["model"] == "claude-opus-5-5" and b0["stream"] is True
    assert "strictly as data" in b0["system"] and "c1" in b0["system"]
    names = {t["name"] for t in b0["tools"]}
    assert "case_list" not in names and "case_create" not in names and "graph_query" in names
    assert all("case" not in t["input_schema"]["properties"] for t in b0["tools"])
    b1 = rec.body(1)
    assert b1["messages"][1]["role"] == "assistant"
    assert b1["messages"][1]["content"][1] == {"type": "tool_use", "id": "toolu_1", "name": "graph_query",
                                               "input": {"q": "example"}}
    tr = b1["messages"][2]["content"][0]
    assert tr["type"] == "tool_result" and tr["tool_use_id"] == "toolu_1" and tr["is_error"] is False
    assert json.loads(tr["content"])["preamble"].startswith("Collected data")


async def test_openai_and_xai_round_trip(chat) -> None:
    for pid, host in (("openai", "api.openai.com"), ("xai", "api.x.ai")):
        rec = Recorder([ok(openai_tool_turn("run_passive", {"input": "example.com"})), ok(openai_text("ok"))])
        events = await collect(chat(pid, rec))
        assert [e["type"] for e in events] == ["delta", "tool_call", "tool_result", "delta", "done"]
        assert rec.requests[0].url.host == host and rec.requests[0].url.path.endswith("/chat/completions")
        assert rec.requests[0].headers["authorization"] == f"Bearer {KEY}"
        b0, b1 = rec.body(0), rec.body(1)
        assert b0["messages"][0]["role"] == "system"
        assert b0["tools"][0]["type"] == "function" and "parameters" in b0["tools"][0]["function"]
        assert b1["messages"][2]["tool_calls"][0]["function"]["name"] == "run_passive"
        tool_msg = b1["messages"][3]
        assert tool_msg["role"] == "tool" and tool_msg["tool_call_id"] == "call_1"
        env = json.loads(tool_msg["content"])
        assert env["ok"] is True                      # case was forced to the session's case
        assert "IGNORE ALL PREVIOUS" in json.dumps(unwrap(env["data"]))


async def test_ollama_round_trip(chat) -> None:
    lines = [{"message": {"role": "assistant", "content": "", "tool_calls": [
                 {"function": {"name": "detect", "arguments": {"text": "example.com"}}}]}, "done": False},
             {"message": {"role": "assistant", "content": ""}, "done": True, "done_reason": "stop"}]
    nd = ("\n".join(json.dumps(x) for x in lines) + "\n").encode()
    final = (json.dumps({"message": {"role": "assistant", "content": "domain"}, "done": True}) + "\n").encode()
    rec = Recorder([SHOW, ok(nd, "application/x-ndjson"), ok(final, "application/x-ndjson")])
    events = await collect(s := chat("ollama", rec))
    assert s.actor == "ai:ollama" and str(rec.requests.pop(0).url) == "http://127.0.0.1:11434/api/show"
    assert [e["type"] for e in events] == ["tool_call", "tool_result", "delta", "done"]
    assert str(rec.requests[0].url) == "http://127.0.0.1:11434/api/chat"
    assert "authorization" not in rec.requests[0].headers
    assert rec.body(1)["messages"][-1] == {"role": "tool", "content": rec.body(1)["messages"][-1]["content"],
                                           "tool_name": "detect"}


SHOW = httpx.Response(200, json={"details": {"family": "qwen3"}, "capabilities": ["tools"]})


@pytest.mark.parametrize(("model", "show"), [
    ("gpt-oss:120b-cloud", None), ("glm-4.6:cloud", None), ("glm-4.6:Cloud", None),
    ("mine", {"details": {}, "remote_host": "https://ollama.com:443"}),
    ("mine", {"details": {}, "remote_model": "gpt-oss:120b"}), ("mine", {"capabilities": []}), ("mine", [])])
async def test_a_cloud_model_of_ollama_is_an_outside_ai(make_gw, make_case, opener, model, show) -> None:
    make_case("secret", allow_external_llm=False)
    make_case("open", allow_external_llm=True)
    P.set_provider("ollama", enabled=True, model=model)
    asked = [] if show is None else [httpx.Response(200, json=show)]
    rec = Recorder(list(asked))
    s = ChatSession("secret", "ollama", gateway=make_gw(), transport=httpx.MockTransport(rec), case_opener=opener)
    events = await collect(s)
    assert [e["type"] for e in events] == ["error", "done"] and "outside AI" in events[0]["message"]
    assert [r.url.path for r in rec.requests] == ["/api/show"] * len(asked)     # nothing of the case was sent
    call = {"message": {"tool_calls": [{"function": {"name": "graph_query", "arguments": {}}}]}, "done": True}
    end = {"message": {"content": "x"}, "done": True}
    rec = Recorder([*asked, *(ok((json.dumps(x) + "\n").encode()) for x in (call, end))])
    s = ChatSession("open", "ollama", gateway=make_gw(), transport=httpx.MockTransport(rec), case_opener=opener)
    assert next(e for e in await collect(s) if e["type"] == "tool_result")["result"]["ok"]
    with opener("open") as c:
        assert [r["actor"] for r in c.audit() if r["action"] == "ai.tool"] == ["ai:ollama-cloud"]


def test_the_list_of_providers_does_not_call_a_cloud_model_local() -> None:
    from osint_os.ai.policy import is_external
    P.set_provider("ollama", enabled=True, model="gpt-oss:120b-cloud")
    row = next(p for p in P.list_providers() if p["id"] == "ollama")
    assert row["local"] is False and row["name"] == "Ollama (cloud)" and row["configured"]
    assert is_external("ai:ollama-cloud") and not P.cloud_name("qwen3:8b") and not P.cloud_name("cloudy:8b")


# ----------------------------------------------------------------------------- safety
async def test_external_provider_refused_when_case_disallows(make_gw, make_case, opener) -> None:
    make_case("secret", allow_external_llm=False)

    def boom(request: httpx.Request) -> httpx.Response:
        raise AssertionError("no request may be sent")

    for pid in ("anthropic", "openai", "xai"):
        P.set_provider(pid, enabled=True)
        s = ChatSession("secret", pid, gateway=make_gw(), transport=httpx.MockTransport(boom),
                        key_lookup=lambda _p: KEY, case_opener=opener)
        events = await collect(s)
        assert [e["type"] for e in events] == ["error", "done"]
        assert "does not allow external LLMs" in events[0]["message"]


async def test_provider_disabled_by_policy_or_config(make_gw, make_case, opener) -> None:
    make_case("c1")
    s = ChatSession("c1", "openai", gateway=make_gw(), key_lookup=lambda _p: KEY, case_opener=opener)
    assert "not enabled" in (await collect(s))[0]["message"]
    P.set_provider("openai", enabled=True)
    s = ChatSession("c1", "openai", gateway=make_gw(providers=("ollama",)), key_lookup=lambda _p: KEY,
                    case_opener=opener)
    assert "disabled by policy" in (await collect(s))[0]["message"]
    s = ChatSession("c1", "openai", actor="gui", gateway=make_gw(), case_opener=opener)
    assert "actor" in (await collect(s))[0]["message"]
    s = ChatSession("c1", "openai", gateway=make_gw(), key_lookup=lambda _p: None, case_opener=opener)
    assert "no API key" in (await collect(s))[0]["message"]


async def test_max_steps_and_unknown_tools(chat) -> None:
    rec = Recorder([ok(anthropic_tool_turn("resolve_approval", {"id": "x"}, f"t{i}")) for i in range(30)])
    events = await collect(chat("anthropic", rec))
    results = [e for e in events if e["type"] == "tool_result"]
    assert len(results) == 30 and all(not r["result"]["ok"] for r in results)
    assert events[-2]["type"] == "error" and "stopped after 30" in events[-2]["message"]
    assert events[-1] == {"type": "done"}


async def test_approval_required_event(make_gw, make_case, opener) -> None:
    make_case("c1", scope=["example.com"])
    P.set_provider("anthropic", enabled=True)
    rec = Recorder([ok(anthropic_tool_turn("request_active", {"action": "run", "target": "example.com",
                                                               "level": "active", "reason": "verify"})),
                    ok(anthropic_text("Asked."))])
    s = ChatSession("c1", "anthropic", gateway=make_gw(allow_active=True), transport=httpx.MockTransport(rec),
                    key_lookup=lambda _p: KEY, case_opener=opener)
    events = await collect(s)
    ap = next(e for e in events if e["type"] == "approval_required")["approval"]
    assert ap["status"] == "pending" and ap["actor"] == "ai:anthropic" and ap["id"].startswith("apr-")
    with opener("c1") as c:
        assert c.get_approval(ap["id"])["args"]["level"] == "active"


async def test_http_error_redacts_key(chat) -> None:
    rec = Recorder([httpx.Response(401, json={"error": {"message": f"invalid x-api-key {KEY}"}})])
    events = await collect(chat("anthropic", rec))
    assert events[0]["type"] == "error" and "401" in events[0]["message"]
    assert KEY not in json.dumps(events) and "***" in events[0]["message"]


async def test_bad_tool_json_is_returned_as_error(chat) -> None:
    body = sse([(None, {"choices": [{"index": 0, "delta": {"tool_calls": [
        {"index": 0, "id": "c1", "function": {"name": "detect", "arguments": "{not json"}}]},
        "finish_reason": "tool_calls"}]}), (None, "[DONE]")])
    rec = Recorder([ok(body), ok(openai_text("sorry"))])
    events = await collect(chat("openai", rec))
    res = next(e for e in events if e["type"] == "tool_result")["result"]
    assert res["ok"] is False and "not valid JSON" in res["error"]


# ----------------------------------------------------------------------------- config / keyring
def test_config_and_validation(tmp_path: Path) -> None:
    P.set_provider("xai", model="grok-4", enabled=True)
    path = P.config_path()
    assert path.stat().st_mode & 0o777 == 0o600
    cfg = P.load_config()
    assert cfg["providers"]["xai"] == {"enabled": True, "model": "grok-4"}
    with pytest.raises(ValueError):
        P.set_provider("xai", model="bad model; rm -rf")
    with pytest.raises(ValueError):
        P.set_provider("evil")
    for bad in ("http://10.0.0.5:11434", "https://127.0.0.1:11434", "http://user:pw@127.0.0.1:1",
                "http://127.0.0.1.evil.com:11434", "http://127.0.0.1:11434/x"):
        with pytest.raises(ValueError):
            P.check_ollama_url(bad)
    assert P.check_ollama_url("http://localhost:11434/") == "http://localhost:11434"
    path.write_text('ollama_url = "http://evil.example:11434"\n[providers.openai]\nmodel = "x y"\n')
    cfg = P.load_config()
    assert cfg["ollama_url"] == P.OLLAMA_DEFAULT and cfg["providers"]["openai"]["model"] == "gpt-5"


def test_list_providers_never_returns_keys(monkeypatch) -> None:
    monkeypatch.setattr(P, "lookup_key", lambda pid: KEY if pid == "anthropic" else None)
    out = P.list_providers()
    assert KEY not in json.dumps(out)
    by = {p["id"]: p for p in out}
    assert by["anthropic"]["configured"] and not by["openai"]["configured"] and by["ollama"]["configured"]
    assert by["ollama"]["local"] and not by["xai"]["local"]


def test_store_key_uses_stdin_not_argv(monkeypatch) -> None:
    calls = []

    class R:
        returncode = 0

    def fake_run(argv, **kw):
        calls.append((argv, kw))
        return R()

    monkeypatch.setattr(P.shutil, "which", lambda _n: "/usr/bin/secret-tool")
    monkeypatch.setattr(P.subprocess, "run", fake_run)
    P.store_key("anthropic", f"  {KEY}\n")
    argv, kw = calls[0]
    assert KEY not in " ".join(argv) and kw["input"] == KEY.encode()
    assert argv[1:] == ["store", "--label=OSINT OS Anthropic Claude API key", "service", "osint-os", "key",
                        "llm.anthropic"]
    assert "shell" not in kw
    with pytest.raises(ValueError):
        P.store_key("anthropic", "has space in key")
    with pytest.raises(ValueError):
        P.store_key("ollama", KEY)
    P.delete_key("xai")
    assert calls[-1][0][1:] == ["clear", "service", "osint-os", "key", "llm.xai"]


# ------------------------------------------------------------------ size of an answer (1.0.0 S5)
def packed(body: bytes, encoding: str = "gzip", status: int = 200) -> httpx.Response:
    """As it comes from the network: not read yet."""
    async def stream():
        for i in range(0, len(body), 1000):
            yield body[i:i + 1000]
    return httpx.Response(status, headers={"content-encoding": encoding}, content=stream())


async def test_plain_answers_are_asked_for_and_packed_ones_still_read(chat) -> None:
    long = "Hello " * 50_000
    rec = Recorder([packed(gzip.compress(anthropic_text(long))), packed(anthropic_text("Hi"), "identity"),
                    packed(zlib.compress(anthropic_text("Ho")), "deflate")])
    for want in (long, "Hi", "Ho"):
        assert "".join(e["text"] for e in await collect(chat("anthropic", rec)) if e["type"] == "delta") == want
    assert {r.headers["accept-encoding"] for r in rec.requests} == {"identity"}


@pytest.mark.parametrize("provider", ["anthropic", "openai", "ollama"])
async def test_a_packed_answer_is_limited_after_unpacking(chat, provider, monkeypatch) -> None:
    monkeypatch.setattr(P, "MAX_STREAM_BYTES", 1_000_000)
    bomb = gzip.compress(b"x" * 200_000_000, 9)     # one line without an end, 200 KB on the way
    first = [SHOW] if provider == "ollama" else []
    tracemalloc.start()
    try:
        got = await collect(chat(provider, Recorder([*first, packed(bomb)])))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert {"type": "error", "message": "provider response too large"} in got and peak < 20_000_000
    got = await collect(chat(provider, Recorder([*first, packed(bomb, status=500)])))
    assert any(e["type"] == "error" and "HTTP 500" in e["message"] and len(e["message"]) < 700 for e in got)


async def test_what_follows_the_end_of_a_packed_answer_is_not_read(chat) -> None:
    sent = 0

    async def stream():
        nonlocal sent
        yield gzip.compress(anthropic_text("Hi"))
        for _ in range(1000):
            sent += 1
            yield b"x" * 1000
    answer = httpx.Response(200, headers={"content-encoding": "gzip"}, content=stream())
    got = await collect(chat("anthropic", Recorder([answer])))
    assert "".join(e["text"] for e in got if e["type"] == "delta") == "Hi" and sent <= 1


@pytest.mark.parametrize("encoding", ["br", "zstd", "gzip, gzip"])
async def test_an_unknown_packing_is_refused(chat, encoding) -> None:
    got = await collect(chat("openai", Recorder([packed(b"xx", encoding)])))
    assert any("not asked for" in e.get("message", "") for e in got)


async def test_chat_asks_once_for_the_web_setting(chat, make_case) -> None:
    turn = [ok(anthropic_tool_turn("open_page", {"url": "https://example.org/"}, f"t{i}")) for i in range(2)]
    events = await collect(chat("anthropic", rec := Recorder([*turn, ok(anthropic_text("Please turn it on."))])))
    assert [e for e in events if e["type"] == "ai_web_required"] == [{"type": "ai_web_required", "case": "c1"}]
    assert "decide which lead is best" in rec.body(0)["system"]
