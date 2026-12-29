"""The summary of an AI (tool ``write_summary``, docs/contracts/ai-gateway.md): where the investigation
stands, one text for a case. It is a row of the case settings, so versions that do not know it read the case
as before, and it is no note: findings and leads never see it.

The text comes from a model that has read hostile pages. ``blocks`` takes it apart into headings, paragraphs,
lists and tables with bold parts and web addresses, and into nothing else: whoever shows it makes plain text
of the pieces. HTML, pictures and links with a text of their own stay the characters they are.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any

from . import audit
from .detect import mask_sensitive, sensitive_kind
from .store import IMPORTED, _dumps

if TYPE_CHECKING:
    from .store import Store

KEY = "ai_summary"
MAX_TEXT = 20_000
MAX_SOURCES, MAX_SOURCE = 30, 2000
MAX_EARLIER = 10
_AI = re.compile(r"(?:ai|mcp):[a-z0-9][a-z0-9._-]{0,31}")
_PROGRAMS = {
    "claude": "Claude Code",
    "codex": "Codex",
    "anthropic": "Claude",
    "openai": "OpenAI",
    "xai": "Grok",
    "ollama": "Ollama",
}


def program(actor: str) -> str:
    """The program behind ``mcp:claude``, "" when it is none that we know by name."""
    return _PROGRAMS.get(actor.removeprefix(IMPORTED).partition(":")[2], "")


def _clean(text: str, limit: int, kinds: list[str]) -> str:
    from ..ai.untrusted import _STRIP_RE  # the characters that no text of an AI or for an AI may have

    def star(part: str) -> str:
        kinds.extend(filter(None, [sensitive_kind(part)]))
        return mask_sensitive(part)

    text = _STRIP_RE.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))
    text = re.sub(r"(?<=\d)[\ufe00-\ufe0f]+(?=\d)", "", text)  # nobody sees these between two digits
    return hidden(text, star)[:limit].strip()


def cleaned(text: Any, sources: Any, kinds: list[str] | None = None) -> dict[str, Any]:
    """``{text, sources}`` as they are stored: no invisible characters, identity and payment numbers starred
    out (``kinds``: gets which). ValueError for something else than texts, or for too much of it."""
    kinds = [] if kinds is None else kinds
    if (
        not isinstance(text, str)
        or not isinstance(sources, list | tuple)
        or not all(isinstance(s, str) for s in sources)
    ):
        raise ValueError("a summary is a text with a list of sources")
    if len(text) > MAX_TEXT:
        raise ValueError(f"the summary is longer than {MAX_TEXT} characters")
    if len(sources) > MAX_SOURCES or any(len(s) > MAX_SOURCE for s in sources):
        raise ValueError(f"at most {MAX_SOURCES} sources with {MAX_SOURCE} characters each")
    (text + "".join(sources)).encode("utf-8")  # a lone surrogate could not be written
    if not (text := _clean(text, MAX_TEXT, kinds)):
        raise ValueError("the summary is empty")
    given = (" ".join(_clean(s, MAX_SOURCE, kinds).split()) for s in sources)
    return {"text": text, "sources": list(dict.fromkeys(s for s in given if s))}


def _whole(row: Any) -> dict[str, Any] | None:
    """What another program has left there may have any form."""
    try:
        if not _AI.fullmatch(row["actor"].removeprefix(IMPORTED)):
            return None
        return {**cleaned(row["text"], row["sources"]), "actor": row["actor"], "ts": float(row["ts"])}
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        return None


def read(store: Store, *, earlier: bool = False) -> dict[str, Any] | None:
    """``{text, sources, actor, ts}`` or None. ``earlier``: also those that it has replaced, newest first."""
    return _of_row(store.settings().get(KEY), earlier)


def _of_row(row: Any, earlier: bool = True) -> dict[str, Any] | None:
    if (now := _whole(row)) is None:
        return None
    old = row.get("earlier")
    kept = [x for x in map(_whole, old[:MAX_EARLIER] if isinstance(old, list) else ()) if x]
    return {**now, "earlier": kept} if earlier else now


def about(summary: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """That there is one, whose and how old."""
    return summary and {"by": summary["actor"], "at": summary["ts"], "chars": len(summary["text"])}


def write(store: Store, text: str, sources: list[str], actor: str) -> dict[str, Any]:
    """Replaces the one that is there, which moves to ``earlier``."""
    if not _AI.fullmatch(actor):
        raise ValueError("only an AI writes this summary")
    kinds: list[str] = []
    new = {**cleaned(text, sources, kinds), "actor": actor, "ts": time.time()}
    with store.tx() as c:
        old = _of_row(store.settings().get(KEY))
        kept = old.pop("earlier") if old else []
        if old and all(old[k] == new[k] for k in ("text", "sources", "actor")):
            return {"saved": "already there", "chars": len(new["text"])}
        kept = [old, *kept][:MAX_EARLIER] if old else []
        c.execute(
            "INSERT INTO settings(key, value_json) VALUES (?, ?) ON CONFLICT(key)"
            " DO UPDATE SET value_json = excluded.value_json",
            (KEY, _dumps({**new, "earlier": kept})),
        )
        # not the text: the log cannot be corrected when the investigator removes the summary
        audit.append(
            c,
            actor,
            "ai.summary",
            {
                "chars": len(new["text"]),
                "sources": len(new["sources"]),
                **({"replaces": about(old)} if old else {}),
            },
        )
    out: dict[str, Any] = {"saved": True, "chars": len(new["text"])}
    if old:
        out["replaced"] = about(old)
    if kinds:
        out["hidden"] = f"identity or payment numbers were starred out ({kinds[0]}): leave them out"
    return out


def remove(store: Store, actor: str) -> bool:
    """With the earlier ones. False: there was none."""
    from .removal import _human, _wipe

    _human(actor)
    with store.tx() as c:
        if not c.execute("DELETE FROM settings WHERE key = ?", (KEY,)).rowcount:
            return False
        audit.append(c, actor, "ai.summary_remove", {})
    _wipe(store)
    return True


def imported(row: Any, now: float) -> dict[str, Any] | None:
    """The one of an archive, as the sender's; its earlier ones and one in a strange form are left out."""
    if (theirs := _whole(row)) is None or not 0 <= theirs["ts"] <= 253402300799.0:
        return None
    return {
        **theirs,
        "actor": IMPORTED + theirs["actor"].removeprefix(IMPORTED),
        "ts": min(theirs["ts"], now),
    }


# --------------------------------------------------------------------------- the text in pieces
MAX_COLUMNS = 12
MAX_ROWS, MAX_CELLS = 200, 2000  # of all tables of a text; what is more is shown as lines
_HEADING = re.compile(r"(#{1,6})\s+(\S.*)")
_ITEM = re.compile(r"([ \t]*)(?:[-*+•]|(\d{1,9})[.)])\s+(\S.*)")
_RULE = re.compile(r"\s*(?:-\s*){3,}|\s*(?:\*\s*){3,}|\s*(?:_\s*){3,}")
_TABLE_RULE = re.compile(r"\|?\s*:?-+:?\s*(?:\|\s*:?-+:?\s*)*\|?")
_CELL_END = re.compile(r"(?<!\\)\|")
_SPAN = re.compile(
    r"`(?P<code>[^`\n]+)`|\*\*(?=\S)(?P<bold>[^*\n]+)\*\*"
    r"|(?<!!)\[(?P<label>[^\[\]\n]{1,300})\]\((?P<to>https?://[^\s()<>]{1,2000})\)"
    r"|(?P<url>https?://[^\s<>\"'`|*]{1,2000})",
    re.IGNORECASE,
)
_IN_BRACKETS = re.compile(r"\s?\((https?://[^\s()<>]{1,2000})\)", re.IGNORECASE)
_QUOTE = re.compile(r"^\s*>[> ]*")
_PARTICLE = re.compile(r"(?<=[A-Za-z0-9])[가-힣]{1,6}$")  # "https://a.example/x에서"


def _address(raw: str) -> str:
    """Without the marks and the Korean particle of the sentence that it stands in."""
    while True:
        cut = raw.rstrip(".,;:!?…·。、」』”’]}")
        if cut.endswith(")") and cut.count(")") > cut.count("("):
            cut = cut[:-1]
        cut = _PARTICLE.sub("", cut)
        if cut == raw:
            return cut
        raw = cut


def spans(line: str) -> list[dict[str, str]]:
    """``{text}``, ``{bold}`` and ``{url}`` in their order."""
    out: list[dict[str, str]] = []
    last = 0

    def put(text: str) -> None:
        if text and out and "text" in out[-1]:
            out[-1]["text"] += text
        elif text:
            out.append({"text": text})

    for m in _SPAN.finditer(line):
        put(line[last : m.start()])
        last = m.end()
        if m["code"]:
            put(m["code"])
        elif m["bold"]:
            if m["bold"].strip() and "://" not in m["bold"]:
                out.append({"bold": m["bold"].replace("`", "").strip()})
            else:  # an address in it stays one
                for part in spans(m["bold"]):
                    put(part["text"]) if "text" in part else out.append(part)
        elif m["label"]:  # where it leads is said, whatever the label says
            put(f"{m['label']} (")
            out.append({"url": m["to"]})
            put(")")
        else:
            url = _address(m["url"])
            if len(url) <= len("https://"):
                put(m["url"])
                continue
            out.append({"url": url})
            put(m["url"][len(url) :])
    put(line[last:])
    return out


def _cells(line: str) -> list[str]:
    line = line.strip()
    parts = _CELL_END.split(line.removeprefix("|"))
    if len(parts) > 1 and not parts[-1].strip():
        parts.pop()
    if len(parts) > MAX_COLUMNS:
        parts[MAX_COLUMNS - 1 :] = [" ".join(parts[MAX_COLUMNS - 1 :])]
    return [p.strip().replace("\\|", "|") for p in parts]


def _lines(text: str) -> list[str]:
    return [x for x in text.split("\n") if not x.strip().startswith("```")]


def _is_head(lines: list[str], i: int) -> bool:
    """Whether a table begins at this line."""
    return (
        "|" in lines[i]
        and i + 1 < len(lines)
        and "-" in (rule := lines[i + 1])
        and "|" in rule
        and _TABLE_RULE.fullmatch(rule.strip()) is not None
    )


def _flat(line: str, table: bool, hide: Callable[[str], str]) -> str:
    """A line without its marks. What ``hide`` finds only when an address in brackets or the border of a cell
    is not there is hidden, too: the addresses move to the end, the cells become one."""
    out, bare, addresses = [], [], []
    for cell in _CELL_END.split(line) if table else [line]:
        shown = "".join(v for p in spans(cell) for v in p.values())
        there = _IN_BRACKETS.findall(shown)
        without = _IN_BRACKETS.sub("", shown) if there else shown
        if there and (safe := hide(without)) != without:
            shown = f"{safe} ({', '.join(there)})"
        out.append(shown)
        bare.append(without)
        addresses += there
    if "|" in line:
        parts = [x for b in bare for p in b.split("|") if (x := p.strip().removesuffix("\\"))]
        whole = " ".join(parts)
        if len(parts) > 1 and (safe := hide(whole)) != whole and safe != " ".join(map(hide, parts)):
            safe += f" ({', '.join(addresses)})" if addresses else ""
            return f"| {safe} |" + " |" * (len(out) - 1) if table else safe
    return "|".join(out)


def plain(text: str, hide: Callable[[str], str] = str) -> str:
    """``text`` as it is read: headings, lists and tables stay, the marks within a line are gone."""
    for _ in range(5):
        lines, out, table = [_QUOTE.sub("", x) for x in _lines(text)], [], False
        for i, line in enumerate(lines):
            if table and i and _is_head(lines, i - 1):
                out.append(line)
                continue
            table = "|" in line and (table or _is_head(lines, i))
            out.append(line if _RULE.fullmatch(line) else _flat(line, table, hide))
        if (new := "\n".join(out)) == text:
            return text
        text = new
    return re.sub(r"\*\*|`|\]\(", " ", text)  # marks made of marks


def hidden(text: str, hide: Callable[[str], str]) -> str:
    """``hide`` for a text that is shown in pieces: what it finds only in the text as it is read is hidden,
    too. The marks within the lines are gone then."""
    shown = hide(plain(text, hide))
    return hide(text) if shown == plain(text) else shown


def blocks(text: str) -> list[dict[str, Any]]:
    """``{kind: "heading", level, spans}`` | ``{kind: "text", lines: [spans]}`` | ``{kind: "list", ordered,
    start, depth, items: [spans]}`` | ``{kind: "table", head: [spans], rows: [[spans]]}``."""
    out: list[dict[str, Any]] = []
    lines = _lines(text)
    room, rows_left = MAX_CELLS, MAX_ROWS
    i, fresh = 0, True  # fresh: an empty line was before this one
    indents: list[int] = []  # of the lists around this line
    while i < len(lines):
        line = lines[i]
        i += 1
        if not line.strip():
            fresh = True
            continue
        line = _QUOTE.sub("", line)
        before, was_fresh, fresh = out[-1] if out else {}, fresh, False
        if _RULE.fullmatch(line) or not line.strip():
            fresh = True
        elif m := _HEADING.fullmatch(line.strip()):
            title = m[2].rstrip("#")  # "## Title ##", but "C#"
            out.append(
                {
                    "kind": "heading",
                    "level": len(m[1]),
                    "spans": spans(title.strip() if title[-1:].isspace() else m[2]),
                }
            )
        elif _is_head([line, *lines[i : i + 1]], 0) and rows_left and room >= len(head := _cells(line)):
            i += 1
            rows: list[list[list[dict[str, str]]]] = []
            room -= len(head)
            more = []
            while i < len(lines) and "|" in lines[i]:
                row = _cells(lines[i])
                i += 1
                if not any(row):
                    continue
                if not rows_left or room < len(head):
                    more.append(spans(" | ".join(row)))
                    continue
                rows_left -= 1
                room -= len(head)
                if len(row) > len(head):
                    row[len(head) - 1 :] = [" ".join(row[len(head) - 1 :])]
                rows.append([spans(c) for c in row + [""] * (len(head) - len(row))])
            out.append({"kind": "table", "head": [spans(c) for c in head], "rows": rows})
            if more:
                out.append({"kind": "text", "lines": more})
        elif m := _ITEM.fullmatch(line):
            indent = len(m[1].expandtabs(4))
            if before.get("kind") != "list":
                indents = []
            while indents and indent < indents[-1]:
                indents.pop()
            if not indents or indent > indents[-1] + 1:
                indents.append(indent)
            depth, ordered = min(len(indents) - 1, 3), m[2] is not None
            if before.get("kind") == "list" and (before["depth"], before["ordered"]) == (depth, ordered):
                before["items"].append(spans(m[3]))
            else:
                out.append(
                    {
                        "kind": "list",
                        "ordered": ordered,
                        "start": int(m[2] or 1),
                        "depth": depth,
                        "items": [spans(m[3])],
                    }
                )
        elif before.get("kind") == "list" and line[:1] in " \t" and not was_fresh:
            before["items"][-1] += [{"text": " "}, *spans(line.strip())]
        elif before.get("kind") == "text" and not was_fresh:
            before["lines"].append(spans(line.strip()))
        else:
            out.append({"kind": "text", "lines": [spans(line.strip())]})
    return out
