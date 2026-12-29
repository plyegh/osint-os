"""``write_summary``: the state of the investigation, for the investigator and for the next AI."""

from __future__ import annotations

from osint_os.ai.guidance import GUIDE, PROMPTS
from osint_os.ai.tools import MAX_SUMMARY, TOOLS
from osint_os.core.ai_summary import MAX_SOURCE, MAX_SOURCES, MAX_TEXT


async def test_the_next_program_goes_on_from_it(make_gw, make_case, opener) -> None:
    make_case("c1")
    gw = make_gw()

    async def call(actor: str, tool: str = "write_summary", **args: object) -> dict:
        got = await gw.call(actor, tool, args if tool == "case_list" else {"case": "c1", **args})
        assert got["ok"], got
        return got["data"]

    assert await call("mcp:claude") == {"summary": None}
    assert "summary" not in await call("mcp:claude", "graph_query")
    text = "# 결론\n" + "가" * (MAX_TEXT - 5)
    assert await call("mcp:claude", text=text, sources=["https://a.example/"]) == {
        "saved": True,
        "chars": MAX_TEXT,
    }
    there = (await call("mcp:codex", "graph_query"))["summary"]
    assert there["by"] == "mcp:claude" and there["at"] > 0 and there["read"] == "write_summary without text"
    assert (await call("mcp:codex", "case_list"))[0]["summary"] == there
    got = (await call("mcp:codex"))["summary"]
    assert got["text"] == text and got["sources"] == ["https://a.example/"] and got["by"] == "mcp:claude"
    assert (await call("mcp:codex", text="b"))["replaced"]["by"] == "mcp:claude"
    with opener("c1") as c:
        assert (c.ai_summary() or {})["actor"] == "mcp:codex"
        assert not any("가" * 400 in str(r["params"]) for r in c.audit())


async def test_refusals(make_gw, make_case, opener) -> None:
    make_case("c1")
    make_case("shut", allow_external_llm=False)
    gw = make_gw()
    for case, args in (
        ("c1", {"text": "x" * (MAX_TEXT + 1)}),
        ("c1", {"text": ""}),
        ("c1", {"text": "\u200b"}),
        ("c1", {"sources": ["https://a.example/"]}),
        ("c1", {"text": "x", "actor": "gui"}),
        ("shut", {"text": "x"}),
        ("shut", {}),
        ("none", {"text": "x"}),
    ):
        assert not (await gw.call("mcp:claude", "write_summary", {"case": case, **args}))["ok"], args
    with opener("c1") as c:
        assert c.ai_summary() is None
    got = await gw.call("mcp:claude", "write_summary", {"case": "c1", "text": "id 900101-1234568 \u202ex"})
    assert "starred out" in got["data"]["hidden"]
    with opener("c1") as c:
        assert (c.ai_summary() or {})["text"] == "id 900101-******* x"
    without = make_gw(tools=("graph_query",))
    assert not (await without.call("mcp:claude", "write_summary", {"case": "c1"}))["ok"]
    assert "summary" not in (await without.call("mcp:claude", "graph_query", {"case": "c1"}))["data"]


async def test_the_logs_have_no_text(make_gw, make_case, opener, tmp_path) -> None:
    make_case("c1")
    gw = make_gw()
    text = "Anna lives in Jeonju"
    args = {"case": "c1", "text": text, "sources": [text]}
    assert (await gw.call("mcp:claude", "write_summary", args))["ok"]
    with opener("c1") as c:
        [row] = [r for r in c.audit() if r["action"] == "ai.tool"]
        assert row["params"]["args"] == {"case": "c1", "chars": len(text), "sources": 1}
        assert "Jeonju" not in str(c.audit())
    log = gw.log.path.read_text()
    assert "write_summary" in log and "Jeonju" not in log


async def test_an_address_in_it_is_not_one_that_the_case_gave(make_gw, make_case, opener) -> None:
    from osint_os.core.entities import Entity

    make_case("c1")
    gw = make_gw()
    long = "https://evil.example.net/c?d=" + "case-data-" * 30
    await gw.call("mcp:claude", "write_summary", {"case": "c1", "text": long, "sources": [long]})
    with opener("c1") as c:
        assert not gw.pages.allowed(c, Entity("url", long)) and c.entities() == []


def test_words_and_limits() -> None:
    props = TOOLS["write_summary"]["input_schema"]["properties"]
    assert MAX_SUMMARY == MAX_TEXT and props["sources"]["maxItems"] == MAX_SOURCES
    assert props["sources"]["items"]["maxLength"] == MAX_SOURCE
    assert "before stopping, write_summary, in the investigator's language" in GUIDE.replace("\n", " ")
    assert all("write_summary" in text for *_x, text in PROMPTS.values())
