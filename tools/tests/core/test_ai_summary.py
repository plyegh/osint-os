"""The summary of an AI: one text for a case (core/ai_summary.py), and every place where it goes."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from osint_os import api
from osint_os.core import ai_summary
from osint_os.core.ai_summary import blocks, spans
from osint_os.core.case import Case
from osint_os.core.entities import Entity
from osint_os.core.leads import leads
from osint_os.core.report import render

EVIL = "<img src=x onerror=alert(1)><script>x</script>"
TEXT = f"""# Conclusion
The shop is **likely fake**: https://shop.example/a_b. {EVIL}
![p](https://pic.example/x.png) [click](https://real.example/) [bad](javascript:alert(1))

| Point | How sure |
|---|---|
| Same number | `sure` |
| one cell |

1. first
2. second
   - inner

## 4. Evidence ##
Kim Chulsoo, 010-1234-5678
"""


@pytest.fixture
def case(tmp_path: Path, cfg) -> Iterator[Case]:
    with Case.create(tmp_path / "cases", "sum", config=cfg) as c:
        c.store.upsert_entity(Entity("domain", "shop.example", trust="analyst", sources=["input"]))
        yield c


def test_one_version_and_the_earlier_ones(case: Case) -> None:
    assert case.ai_summary() is None
    assert case.write_ai_summary("one", [], actor="mcp:claude") == {"saved": True, "chars": 3}
    assert case.write_ai_summary("one", [], actor="mcp:claude")["saved"] == "already there"
    got = case.write_ai_summary("two", ["https://a.example/", "https://a.example/", " "], actor="ai:xai")
    assert got["replaced"]["by"] == "mcp:claude"
    now = case.ai_summary(earlier=True)
    assert now and (now["text"], now["actor"], now["sources"]) == ("two", "ai:xai", ["https://a.example/"])
    assert [x["text"] for x in now["earlier"]] == ["one"]
    for n in range(15):
        case.write_ai_summary(f"n{n}", [], actor="mcp:codex")
    now = case.ai_summary(earlier=True)
    assert now and len(now["earlier"]) == ai_summary.MAX_EARLIER and now["earlier"][0]["text"] == "n13"
    log = [r for r in case.audit() if r["action"] == "ai.summary"]
    assert len(log) == 17 and log[1]["params"]["replaces"]["by"] == "mcp:claude" and case.verify_audit()[0]
    with pytest.raises(PermissionError):
        case.remove_ai_summary(actor="mcp:claude")
    assert case.remove_ai_summary(actor="gui") is True and case.remove_ai_summary(actor="gui") is False
    assert case.ai_summary() is None and case.audit()[-1]["action"] == "ai.summary_remove"


def test_what_is_refused_and_cleaned(case: Case) -> None:
    for text, sources, actor in (
        ("x" * 20_001, [], "mcp:a"),
        (" \u200b\n", [], "mcp:a"),
        ("x", [], "gui"),
        ("x", [], "imported:mcp:a"),
        ("x", ["y"] * 31, "mcp:a"),
        ("x", ["y" * 2001], "mcp:a"),
        ("\ud800", [], "mcp:a"),
        (3, [], "mcp:a"),
    ):
        with pytest.raises(ValueError):
            case.write_ai_summary(text, sources, actor=actor)  # type: ignore[arg-type]
    assert case.ai_summary() is None
    got = case.write_ai_summary(
        "a\u202eb\x1b\r\nc 900101-1234568 4111 1111 1111 1111", ["900101-1234568"], actor="mcp:a"
    )
    assert "hidden" in got
    now = case.ai_summary()
    assert now and now["text"].startswith("ab\nc ") and now["sources"] == ["900101-*******"]
    assert "1234568" not in now["text"] and "4111" not in now["text"]
    assert case.write_ai_summary("가" * 20_000, [], actor="mcp:a")["chars"] == 20_000


@pytest.mark.parametrize(
    "row",
    [
        None,
        3,
        [],
        {},
        {"text": "x"},
        {"text": 3, "sources": [], "actor": "mcp:a", "ts": 1},
        {"text": "x", "sources": [], "actor": "gui", "ts": 1},
        {"text": "x", "sources": [], "actor": "mcp:a", "ts": "z"},
    ],
)
def test_a_strange_row_is_no_summary(case: Case, row: object) -> None:
    case.store.set_settings({ai_summary.KEY: row})
    assert case.ai_summary(earlier=True) is None
    render(case, "html")


def test_it_is_no_evidence(case: Case) -> None:
    before = case.findings(), leads(case, web=True)
    case.write_ai_summary("[sure] shop.example is https://other.example/", [], actor="mcp:claude")
    assert (case.findings(), leads(case, web=True)) == before
    assert case.store.notes() == [] and ai_summary.KEY not in case.settings
    for fmt in ("csv", "graphml", "stix"):
        out = case.export_data(fmt, case.path / "exports" / f"x.{fmt}")
        assert b"other.example" not in out.read_bytes()


# ------------------------------------------------------------------------------------ the pieces
def test_blocks() -> None:
    kinds = [(b["kind"], b.get("level") or b.get("depth")) for b in blocks(TEXT)]
    assert kinds == [
        ("heading", 1),
        ("text", None),
        ("table", None),
        ("list", 0),
        ("list", 1),
        ("heading", 2),
        ("text", None),
    ]
    table = blocks(TEXT)[2]
    assert table["head"] == [[{"text": "Point"}], [{"text": "How sure"}]] and table["rows"][1][1] == []
    assert blocks(TEXT)[5]["spans"] == [{"text": "4. Evidence"}]
    assert [len(b["items"]) for b in blocks("- a\n  - b\n- c\n\n- d")] == [1, 1, 2]
    assert blocks("```\n# x\n```\n---\n> q")[-1] == {"kind": "text", "lines": [[{"text": "q"}]]}
    assert blocks("") == [] and blocks("|\n|-") and blocks("C#\n# C#")[1]["spans"] == [{"text": "C#"}]


@pytest.mark.parametrize(
    "line, urls",
    [
        ("see https://a.example/x.", ["https://a.example/x"]),
        ("(https://a.example/x)", ["https://a.example/x"]),
        ("https://a.example/x에서 봤다", ["https://a.example/x"]),
        ("https://ko.wikipedia.org/wiki/서울", ["https://ko.wikipedia.org/wiki/서울"]),
        ("https://en.wikipedia.org/wiki/A_(b)", ["https://en.wikipedia.org/wiki/A_(b)"]),
        ("**https://a.example/**", ["https://a.example/"]),
        ("[x](https://a.example/)", ["https://a.example/"]),
        ("[x](javascript:alert(1)) ftp://a.example https://", []),
        ("`https://a.example/`", []),
    ],
)
def test_addresses(line: str, urls: list[str]) -> None:
    got = spans(line)
    assert [p["url"] for p in got if "url" in p] == urls
    if "[" not in line:  # nothing of the text is lost
        assert "".join(v for p in got for v in p.values()) == re.sub(r"\*\*|`", "", line)


def test_hostile_texts_take_no_time() -> None:
    began = time.monotonic()
    for part in (
        "**a",
        "`",
        "[",
        "[a](",
        "https://)",
        "# ",
        "#",
        "|",
        "|-",
        "- ",
        " ",
        "--- ",
        "\\|",
        ">",
        "*",
        "> - ",
        "https://a.example/)",
        "\n- ",
    ):
        blocks(part * (20_000 // len(part)))
        blocks("# a" + part * (19_000 // len(part)) + "x")
        ai_summary.cleaned("a|b\n-|-\n" + part * (19_000 // len(part)), [])
    wide = "|" * 6000 + "\n" + "|-" * 3000 + "|\n" + "|a\n" * 2600
    assert max(len(r) for b in blocks(wide) for r in b.get("rows", [])) <= ai_summary.MAX_COLUMNS
    assert time.monotonic() - began < 10


# ------------------------------------------------------------------------------------ the report
@pytest.mark.parametrize(
    "lang, title, mark",
    [
        ("en", "Summary by an AI", "Written by an AI, not checked by a person"),
        ("ko", "AI가 쓴 요약", "AI가 적었고 사람이 확인하지 않았습니다"),
    ],
)
def test_report(case: Case, lang: str, title: str, mark: str) -> None:
    case.write_ai_summary(TEXT, ["https://src.example/<b>"], actor="mcp:claude")
    html = render(case, "html", lang).decode()
    assert f"<h3>{title}</h3>" in html and mark in html and "Claude Code" in html
    assert "<img" not in html and "<script" not in html and "href" not in html and "&lt;img" in html
    assert (
        "<h4>Conclusion</h4>" in html and "<strong>likely fake</strong>" in html and "<td>sure</td>" in html
    )
    assert "<code>https://shop.example/a_b</code>." in html and '<ul class="d1"><li>inner' in html
    md = render(case, "md", lang).decode()
    part = md[md.index(f"### {title}") : md.index("\n## ", md.index(f"### {title}"))]
    assert mark in part and "> #### Conclusion" in part and "> | Same number | sure |" in part
    assert "**likely fake**" in part and "` https://shop.example/a_b `" in part and "&lt;img" in part
    assert "> 1. first" in part and ">     - inner" in part and "\\!\\[p\\]" in part
    outside = re.sub(r"(`+) .*? \1", "", part)
    assert "://" not in outside and "<" not in outside
    said = json.loads(render(case, "json", lang))["ai_summary"]
    assert said["by_ai"] is True and said["actor"] == "mcp:claude" and said["text"].startswith("# Conclusion")
    # the switch of the notes
    for fmt in ("html", "md"):
        assert title not in render(case, fmt, lang, {"sections": ["findings", "method"]}).decode()
    case.remove_ai_summary(actor="gui")
    assert title not in render(case, "html", lang).decode()


@pytest.mark.parametrize("fmt", ["html", "md", "json"])
def test_report_hides_what_is_to_be_hidden(case: Case, fmt: str) -> None:
    case.store.upsert_entity(Entity("person", "Kim Chulsoo"))
    case.write_ai_summary(
        TEXT + "이름: 박서준 mail kim@shop.example",
        ["https://x.example/?m=kim@shop.example"],
        actor="mcp:claude",
    )
    text = render(case, fmt, "en", {"mask": ["phones", "emails", "names"]}).decode()
    for secret in ("Chulsoo", "1234-5678", "박서준", "kim@shop"):
        assert secret not in text
    assert "likely fake" in text and ("Claude Code" in text)


MASKED = {"mask": ["phones", "emails", "names"]}


@pytest.mark.parametrize(
    "text",
    [
        "Hong Gil**dong**",
        "**Hong** `Gildong`",
        "[Hong](https://a.example/) Gildong",
        "[Hong Gil](https://a.example/)dong",
        "Hong Gil`**`do`**`ng",
        "> **Hong**\n> Gildong",
        "| a | b |\n|-|-|\n| Hong | Gildong |",
        "| a | b |\n|-|-|\n| **Hong** | [Gildong](https://a.example/) |",
        "010-9999-`8888`",
        "010-**9999-8888**",
        "| a | b |\n|-|-|\n| 010-9999- | 8888 |",
        "kim.new**@corp.example**",
        "**Name**: Kim Chulsoo",
    ],
)
def test_marks_do_not_keep_a_text_from_being_hidden(case: Case, text: str) -> None:
    case.store.upsert_entity(Entity("person", "Hong Gildong"))
    case.write_ai_summary(f"# T\n{text}\n\nthe **end**", [text.replace("\n", " ")], actor="mcp:claude")
    for fmt in ("html", "md", "json"):
        out = render(case, fmt, "en", MASKED).decode()
        shown = re.sub(r"<[^>]*>|[\\*`|\s]|https://a.example/", "", out)
        for secret in ("Gildong", "Hong", "8888", "corp.example", "Chulsoo"):
            # not inside an identifier or hash of the case, which can hold these digits by chance
            assert not re.search(rf"(?<![0-9a-f]){secret}(?![0-9a-f])", shown), (fmt, secret)
        assert "[" in out and "end" in out


@pytest.mark.parametrize(
    "text",
    [
        "900101-**1234568**",
        "9001`01-12345`68",
        "[900101](https://a.example/)-1234568",
        "| a | b |\n|-|-|\n| 900101- | 1234568 |",
        "| a |\n|-|\n| 900101-\\|1234568 |",
        "4111 1111 **1111** 1111",
        "- x\n> 900101-`1234568`",
        "9001\ufe0f01-1234568",
    ],
)
def test_marks_do_not_keep_a_number_from_being_starred_out(case: Case, text: str) -> None:
    got = case.write_ai_summary(text, [text], actor="mcp:a")
    now = case.ai_summary()
    assert "hidden" in got and now
    for kept in (now["text"], *now["sources"]):
        digits = re.sub(r"https://a.example/|\D", "", kept)
        assert digits in ("900101", "1111") and "*" in kept
    assert case.ai_summary() == now


def test_the_stars_of_a_number_are_no_marks(case: Case) -> None:
    case.write_ai_summary("4111 1111 **1111** 1111, 900101-1234568 and **more**", [], actor="mcp:a")
    out = render(case, "html").decode()
    assert "**** **** **** 1111, 900101-******* and " in out


def test_a_text_without_secrets_keeps_its_marks(case: Case) -> None:
    case.write_ai_summary(TEXT.partition("## 4")[0], [], actor="mcp:a")
    assert "**likely fake**" in (case.ai_summary() or {})["text"]
    assert "<strong>likely fake</strong>" in render(case, "html", "en", MASKED).decode()


def test_a_large_table_is_cut() -> None:
    def cells(text: str) -> int:
        got = blocks(text)
        return sum(len(r) for b in got if b["kind"] == "table" for r in (b["head"], *b["rows"]))

    assert cells("|" * 13 + "\n-|-\n" + "|\n" * 9980) == 12  # empty rows are none
    rows = "a|b\n-|-\n" + "".join(f"{n}|**x**\n" for n in range(1500))
    table, rest = blocks(rows)
    assert len(table["rows"]) == ai_summary.MAX_ROWS and rest["kind"] == "text"
    assert rest["lines"][-1] == [{"text": "1499 | "}, {"bold": "x"}] and len(rest["lines"]) == 1300
    for wide in ("|a" * 12 + "\n|-|-\n" + "|a\n" * 900, ("|a" * 12 + "\n|-|-\n\n") * 600):
        assert cells(wide) <= ai_summary.MAX_CELLS


# ------------------------------------------------------------------------------------ the archive
def test_archive(case: Case, tmp_path: Path) -> None:
    case.write_ai_summary("old", [], actor="mcp:claude")
    case.write_ai_summary("new", ["https://a.example/"], actor="mcp:codex")
    out = case.export(tmp_path / "a.tar.zst")
    with api.import_case(out, name="imp", actor="gui") as c:
        got = c.ai_summary(earlier=True)
        assert got and (got["text"], got["actor"], got["earlier"]) == ("new", "imported:mcp:codex", [])
        html = render(c, "html").decode()
        assert "from the sender, not checked here" in html and "Codex" in html
        c.write_ai_summary("mine", [], actor="mcp:claude")
        now = c.ai_summary(earlier=True)
        assert now and now["earlier"][0]["actor"] == "imported:mcp:codex"
        again = c.export(tmp_path / "b.tar.zst")
    with api.import_case(again, name="imp2", actor="gui") as c:
        assert (c.ai_summary() or {})["actor"] == "imported:mcp:claude"


@pytest.mark.parametrize(
    "change",
    [
        {"text": "x" * 20_001},
        {"actor": "gui"},
        {"ts": -1},
        {"ts": 1e300},
        {"sources": "x"},
        {"text": "\u202e"},
    ],
)
def test_a_broken_one_in_an_archive_is_left_out(case: Case, tmp_path: Path, change: dict) -> None:
    case.store.set_settings(
        {ai_summary.KEY: {"text": "x", "sources": [], "actor": "mcp:a", "ts": 1.0} | change}
    )
    with api.import_case(case.export(tmp_path / "a.tar.zst"), name="imp", actor="gui") as c:
        assert ai_summary.KEY not in c.store.settings()
