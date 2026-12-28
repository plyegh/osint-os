#!/usr/bin/env python3
"""The guides as HTML for reading without a network (role 9; run by stage-payload, verify-payload and
build-update).

    docs-html.py <docs dir> <new out dir>

docs/<name>[.ko].md -> <name>.{ko,en}.html for the names in PAGES: one file each, no script, nothing loaded
from outside (the page forbids it, too). Knows only the Markdown that these files use: headings, paragraphs,
lists, tables, code, bold, italic, links. Everything else stops the build instead of looking wrong. All text
is escaped; HTML in the source is shown as text. The same source gives the same bytes.
"""

from __future__ import annotations

import base64
import hashlib
import re
import sys
from html import escape
from pathlib import Path

PAGES = {
    "INSTALL.md": "INSTALL.en.html",
    "INSTALL.ko.md": "INSTALL.ko.html",
    "GUIDE.md": "GUIDE.en.html",
    "GUIDE.ko.md": "GUIDE.ko.html",
    "RESPONSIBLE_USE.md": "RESPONSIBLE_USE.en.html",
    "RESPONSIBLE_USE.ko.md": "RESPONSIBLE_USE.ko.html",
    "PRIVACY.md": "PRIVACY.en.html",
    "PRIVACY.ko.md": "PRIVACY.ko.html",
}
CSS = """
:root { color-scheme: light dark }
body { font: 16px/1.65 "Inter Variable", "Noto Sans CJK KR", "Noto Sans", sans-serif; max-width: 46rem;
  margin: 0 auto; padding: 1.5rem 1rem 4rem; word-break: keep-all; overflow-wrap: anywhere }
h1, h2, h3, h4 { line-height: 1.3; margin: 2em 0 .5em }
h1 { margin-top: .5em }
h2 { border-top: 1px solid #8886; padding-top: 1em }
code, pre { font: .9em/1.5 "Fira Code", monospace; background: #8882; border-radius: 4px }
code { padding: .1em .3em }
pre { padding: .8em; overflow-x: auto; white-space: pre-wrap }
pre code { padding: 0; background: none; font-size: 1em }
table { border-collapse: collapse; margin: 1em 0 }
th, td { border: 1px solid #8886; padding: .4em .7em; text-align: left; vertical-align: top }
li { margin: .3em 0 }
a.out::after { content: " (" attr(href) ")"; font-size: .85em }
@media print { body { max-width: none } }
"""
CSS_HASH = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
CSP = f"default-src 'none'; base-uri 'none'; form-action 'none'; style-src 'sha256-{CSS_HASH}'"
ITEM = re.compile(r"( *)([*-]|\d{1,3}\.)( +)(?=\S)")
FENCE = re.compile(r" *```([a-z]*)$")
HEADING = re.compile(r"(#{1,4}) +(.+?)$")
RULER = re.compile(r"\|(?: *:?-+:? *\|)+$")
UNKNOWN = re.compile(r">|<!--|!\[|(?:---+|\*\*\*+|___+|===+)$|</?[a-z]+[ >]|\[[^]]+\]:|#")
INLINE = re.compile(
    r"""(?P<ticks>`+)(?P<code>.+?)(?<!`)(?P=ticks)(?!`)
    |\\(?P<char>[!-/:-@\[-`{-~])
    |\[(?P<label>(?:[^\[\]`]|`[^`]+`)+)\]\((?P<href>[^()\s]+)\)
    |<(?P<auto>https://[^\s<>]+)>
    |\*\*(?P<bold>(?=\S).+?(?<=[^\s]))\*\*
    |(?<![\w*])\*(?P<italic>(?=[^\s*]).+?(?<=[^\s*]))\*(?!\*)""",
    re.X | re.S,
)


class Page:
    def __init__(self, name: str, lines: list[str]):
        self.name, self.lines = name, lines
        self.ids: set[str] = set()
        self.wanted: set[str] = set()
        self.title = ""

    def stop(self, why: str, line: str) -> SystemExit:
        return SystemExit(f"{self.name}: {why}: {line.strip()[:100]!r} (see installer/docs-html.py)")

    # ---- inside a line
    def inline(self, text: str) -> str:
        out, at = [], 0
        for m in INLINE.finditer(text):
            out += [self.plain(text[at : m.start()]), self.piece(m)]
            at = m.end()
        return "".join(out) + self.plain(text[at:])

    def plain(self, text: str) -> str:
        if "**" in text or "`" in text or "](" in text:
            raise self.stop("this markup is not closed", text)
        return escape(text)

    def piece(self, m: re.Match) -> str:
        if m["code"]:
            return f"<code>{escape(' '.join(m['code'].split()))}</code>"
        if m["char"]:
            return escape(m["char"])
        if m["bold"]:
            return f"<strong>{self.inline(m['bold'])}</strong>"
        if m["italic"]:
            return f"<em>{self.inline(m['italic'])}</em>"
        if m["auto"]:
            return self.link(m["auto"], escape(m["auto"]))
        return self.link(m["href"], self.inline(m["label"]))

    def link(self, href: str, label: str) -> str:
        out = ""
        if href.startswith("#"):
            self.wanted.add(href[1:])
        elif re.match(r"[a-z][a-z0-9+.-]*:", href, re.I) and not href.startswith("https://"):
            raise self.stop("only https links", href)
        elif not href.startswith("https://"):
            return label  # another file: both viewers (Studio, open-file) show only this one
        elif label != escape(href):
            out = ' class="out"'  # the address is shown behind the text: there may be no network, or paper
        return f'<a{out} href="{escape(href)}" rel="noreferrer">{label}</a>'

    # ---- lines
    def starts_block(self, line: str) -> bool:
        item = ITEM.match(line)
        return bool(
            FENCE.match(line)
            or HEADING.match(line)
            or line.startswith("|")
            or item
            and item[2] in ("*", "-", "1.")
        )

    def blocks(self, lines: list[str], first_bare: bool = False) -> str:
        """first_bare: the first paragraph of a list item gets no <p>."""
        out, i = [], 0
        while i < len(lines):
            line = lines[i]
            if not line.strip():
                i += 1
            elif m := FENCE.match(line):
                end = next((n for n in range(i + 1, len(lines)) if lines[n].strip() == "```"), None)
                if end is None:
                    raise self.stop("this code is not closed", line)
                pad = len(line) - len(line.lstrip())
                body = "\n".join(x[min(pad, len(x) - len(x.lstrip())) :] for x in lines[i + 1 : end])
                out.append(f"<pre><code>{escape(body)}</code></pre>")
                i = end + 1
            elif m := HEADING.match(line):
                out.append(self.heading(len(m[1]), m[2]))
                i += 1
            elif line.startswith("|"):
                end = next((n for n in range(i, len(lines)) if not lines[n].startswith("|")), len(lines))
                out.append(self.table(lines[i:end]))
                i = end
            elif ITEM.match(line):
                html, i = self.list(lines, i)
                out.append(html)
            elif UNKNOWN.match(line.strip()):
                raise self.stop("this Markdown is not supported", line)
            else:
                end = next(
                    (
                        n
                        for n in range(i + 1, len(lines))
                        if not lines[n].strip() or self.starts_block(lines[n])
                    ),
                    len(lines),
                )
                if any(UNKNOWN.match(x.strip()) for x in lines[i:end]):
                    raise self.stop("this Markdown is not supported", " ".join(lines[i:end]))
                text = self.inline("\n".join(x.strip() for x in lines[i:end]))
                out.append(text if first_bare and not out else f"<p>{text}</p>")
                i = end
        return "\n".join(out)

    def heading(self, level: int, text: str) -> str:
        words = re.sub(r"[`*]", "", text)
        name = re.sub(r"[^\w -]", "", words.lower()).replace(" ", "-")  # as GitHub names them
        if name in self.ids:
            raise self.stop("two headings with the same name", text)
        self.ids.add(name)
        self.title = self.title or words
        return f'<h{level} id="{escape(name)}">{self.inline(text)}</h{level}>'

    def table(self, rows: list[str]) -> str:
        if len(rows) < 3 or not RULER.match(rows[1].strip()):
            raise self.stop("not a table", rows[0])
        out = []
        for n, row in enumerate(rows):
            cells = [c.replace("\\|", "|").strip() for c in re.split(r"(?<!\\)\|", row.strip())]
            if cells[0] or cells[-1] or len(cells) != rows[1].count("|") + 1:
                raise self.stop("a table row with more or fewer cells", row)
            tag = "td" if n else "th"
            if n != 1:
                out.append(
                    "<tr>" + "".join(f"<{tag}>{self.inline(c)}</{tag}>" for c in cells[1:-1]) + "</tr>"
                )
        return "<table>\n" + "\n".join(out) + "\n</table>"

    def list(self, lines: list[str], i: int) -> tuple[str, int]:
        first = ITEM.match(lines[i])
        assert first
        numbered, items = first[2][0].isdigit(), []
        while (
            i < len(lines)
            and (m := ITEM.match(lines[i]))
            and m[1] == first[1]
            and (m[2][0].isdigit() if numbered else m[2] == first[2])
        ):
            pad, item = m.end(), [lines[i][m.end() :]]
            i += 1
            while i < len(lines):
                line = lines[i]
                deep = line.startswith(" " * pad)
                if (
                    line.strip()
                    and not deep
                    and (not item[-1].strip() or self.starts_block(line) or ITEM.match(line))
                ):
                    break
                item.append(line[pad:] if deep else line.strip())
                i += 1
            items.append(f"<li>{self.blocks(item, first_bare=True)}</li>")
        tag = "ol" if numbered else "ul"
        start = f' start="{int(first[2][:-1])}"' if numbered and first[2] != "1." else ""
        return f"<{tag}{start}>\n" + "\n".join(items) + f"\n</{tag}>", i


def convert(name: str, text: str) -> str:
    lang = "ko" if name.endswith(".ko.md") else "en"
    page = Page(name, text.expandtabs(4).splitlines())
    body = page.blocks(page.lines)
    if missing := page.wanted - page.ids:
        raise SystemExit(f"{name}: links to headings that are not there: {', '.join(sorted(missing))}")
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(page.title or name)}</title>
<style>{CSS}</style>
</head>
<body>
{body}
</body>
</html>
"""


def main(docs: Path, out: Path) -> None:
    missing = [name for name in PAGES if not (docs / name).is_file()]
    if missing:
        raise SystemExit(f"missing in {docs}: {', '.join(missing)}")
    out.mkdir(parents=True)
    for name, target in PAGES.items():
        (out / target).write_text(convert(name, (docs / name).read_text(encoding="utf-8")), encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(Path(sys.argv[1]), Path(sys.argv[2]))
