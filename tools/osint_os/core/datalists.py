"""Official sanctions lists kept on this computer (contract D3).

``update_sanctions()`` runs only for the command ``osint data update sanctions``: never at start, never
for a module or the AI gateway. It downloads through the engine's own guarded client (Tor mode, address
guard, declared hosts), parses strictly and replaces one list at a time: a list that fails keeps its
older copy. ``search()`` reads the local files only, so the searched name never leaves the computer.

Each list becomes one SQLite file with the names, their words and the exact identifiers (IMO, MMSI,
crypto addresses), written whole and moved into place. Sources (checked 2026-12-24):

* OFAC SDN: SDN.CSV, ALT.CSV, SDN_COMMENTS.CSV of https://sanctionslist.ofac.treas.gov/Home/static/sdn.html,
  no header, ``-0-`` = empty; the comments file continues remarks cut at 1000 characters.
* UN: consolidated.xml. UK: UK-Sanctions-List.xml (Open Government Licence v3.0).

OFAC and the UN answer with a redirect to a storage host; those exact hosts are allowed, no wildcard.
"""
from __future__ import annotations

import asyncio
import contextlib
import csv
import dataclasses
import datetime as dt
import difflib
import hashlib
import io
import json
import math
import os
import re
import sqlite3
import time
import unicodedata
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any
from xml.parsers import expat  # nosec B407

from ..config import Config
from .fsutil import ensure_private_dir, write_private
from .module import EgressDenied, ModuleError

if TYPE_CHECKING:
    import httpx

    from .net import PolicyHttpClient

FORMAT = 1                          # of the local files; another number means: download again
MAX_AGE_DAYS = 30
UPDATE_COMMAND = "osint data update sanctions"
MAX_ENTRIES = 200_000
MAX_NAMES = 500                     # per entry
MAX_NAME = 300                      # characters
MAX_WORDS = 12                      # a longer text is not a name
MAX_PER_LIST = 5                    # candidates returned per list
_MAX_TEXT = 200_000                 # characters in one record of a list
_MAX_NODES = 20_000                 # XML elements in one record
_MAX_XML_NAMES = 2_000              # different element and attribute names in one file
_MAX_XML_DEPTH = 30
_KEEP = 0.8                         # a new copy with less than this share of the older one looks cut off
_CLOCK_SKEW = 300                   # seconds


@dataclasses.dataclass(slots=True)
class Entry:
    ref: str
    kind: str                       # person | entity | vessel | aircraft
    names: list[tuple[str, bool]]   # (name, weak alias); the first one is the primary name
    program: str = ""
    details: str = ""               # what helps to tell two people apart: birth, nationality, remarks
    ids: set[str] = dataclasses.field(default_factory=set)


@dataclasses.dataclass(frozen=True, slots=True)
class Source:
    id: str
    label: str
    urls: tuple[tuple[str, int], ...]           # (url, size cap in bytes)
    hosts: tuple[str, ...]
    parse: Callable[[list[bytes]], tuple[str, list[Entry]]]      # (date in the file, entries)


# ---------------------------------------------------------------- words of a name
_FOLD = str.maketrans({"ø": "o", "ł": "l", "đ": "d", "ð": "d", "þ": "th", "æ": "ae", "œ": "oe", "ı": "i",
                       "ی": "ي", "ک": "ك", "ى": "ي", "ـ": None} | dict.fromkeys("'’‘ʼʻ`´ʾʿ"))
_MARKS = re.compile("[\u0300-\u036f\u0591-\u05c7\u0610-\u061a\u064b-\u065f\u0670]")
_INITIALS = re.compile(r"(?<=\b\w)\.(?=\w\b)")       # S.A. -> SA
_CJK = re.compile("[\u1100-\u11ff\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]+")
_MUHAMMAD = re.compile(r"m[ou]h?amm?[ae]d")
# Articles and legal forms: they say nothing about who it is.
_FILLER = frozenset("""al el ul ad as ash ar at bin ibn bint abu the of and for de la le du des del da di y e
    ltd limited llc llp lp inc incorporated corp corporation co company sa sas sarl srl spa ag gmbh kg bv nv
    ab as oy plc pte pty pvt fze fzco fzc jsc ojsc pjsc cjsc pao oao zao ooo ao tov doo kft sro cv rl jv
    mr mrs dr""".split())


def words(name: str) -> tuple[str, ...]:
    """The distinct words of a name, sorted, without case, accents, articles and legal forms."""
    text = unicodedata.normalize("NFKD", name.casefold()).translate(_FOLD)
    text = unicodedata.normalize("NFC", _INITIALS.sub("", _MARKS.sub("", text)))
    out = "".join(c if c.isalnum() or unicodedata.category(c)[0] == "M" else " " for c in text).split()
    if out and all(_CJK.fullmatch(w) for w in out):
        return ("".join(out),)                      # 김 정은 = 김정은
    out = ["muhammad" if _MUHAMMAD.fullmatch(w) else w for w in out]
    return tuple(sorted({w for w in out if w not in _FILLER} or set(out)))


# ---------------------------------------------------------------- exact identifiers
_IMO = re.compile(r"\bIMO\b[^0-9;]{0,20}([0-9]{7})(?![0-9])", re.IGNORECASE)
_MMSI = re.compile(r"\bMMSI\b[^0-9;]{0,20}([0-9]{9})(?![0-9])", re.IGNORECASE)
_CRYPTO_LABEL = re.compile(r"Digital Currency Address\s*-\s*\w{2,10}\s+([A-Za-z0-9:]{20,120})")
_CRYPTO = re.compile(r"(?<![A-Za-z0-9])(0x[0-9a-fA-F]{40}|(?:bc|ltc)1[0-9a-z]{20,90}"
                     r"|[1-9A-HJ-NP-Za-km-z]{25,100})(?![A-Za-z0-9])")


def crypto_id(address: str) -> str:
    """One spelling per address: hex and bech32 ignore case, base58 does not."""
    a = address.strip().removeprefix("bitcoincash:")
    return "crypto:" + (a.lower() if re.match(r"(?i)0x|(?:bc|ltc|tb)1", a) else a)


def _ids(text: str, *, ship: bool) -> set[str]:
    out = {crypto_id(a) for rx in (_CRYPTO_LABEL, _CRYPTO) for a in rx.findall(text)}
    if ship:            # companies have IMO numbers, too, from another series
        out |= {f"imo:{n}" for n in _IMO.findall(text)} | {n for n in _MMSI.findall(text)}
    return out


def _clean(value: str | None, limit: int = MAX_NAME) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in value or "").split())[:limit]


# ---------------------------------------------------------------- parsers
class _Node:
    __slots__ = ("tag", "text", "kids")

    def __init__(self, tag: str) -> None:
        self.tag, self.text, self.kids = tag, "", []  # type: str, str, list[_Node]

    def all(self, tag: str) -> Iterator[_Node]:
        for k in self.kids:
            if k.tag == tag:
                yield k
            yield from k.all(tag)

    def get(self, tag: str) -> str:
        return next((n.text.strip() for n in self.all(tag) if n.text.strip()), "")

    def values(self, *tags: str) -> list[str]:
        """Texts of the elements with these names, or of the leaves below them."""
        leaves = (leaf for t in tags for n in self.all(t) for leaf in ([n, *n.kids]))
        return [t for t in (_clean(n.text) for n in leaves) if t]


# DTD and entities are refused here, so the expat of the standard library is enough.
def _records(data: bytes, root: str, tags: frozenset[str],
             make: Callable[[_Node], Entry], head: str = "") -> tuple[dict[str, str], list[Entry]]:
    """(attributes of the root and the text of ``head``, an entry of each element named in ``tags``). A
    document type declaration, an entity, another root, deep nesting or an oversized record ends the
    parsing. Only one record is held as a tree at any time."""
    parser = expat.ParserCreate()
    parser.buffer_text = True
    stack: list[_Node] = []
    about: dict[str, str] = {}
    found: list[Entry] = []
    texts: dict[int, list[str]] = {}        # by depth: joined once, when the element ends
    depth = size = nodes = 0
    take = False                    # inside a record, or inside ``head``

    def refuse(*_: Any) -> int:
        raise ValueError("a document type or entity declaration is not allowed")

    def start(tag: str, attrs: dict[str, str]) -> None:
        nonlocal depth, take, size, nodes
        depth += 1
        if depth == 1:
            if tag != root:
                raise ValueError(f"not the expected document (<{tag[:40]}>)")
            about.update(attrs)
        if depth > _MAX_XML_DEPTH:
            raise ValueError("nested too deeply")
        if len(parser.intern) > _MAX_XML_NAMES:
            raise ValueError("too many different element names")
        if not take:
            size = nodes = 0
        take = take or tag in tags or (bool(head) and tag == head)
        if take:
            nodes += 1
            if nodes > _MAX_NODES:
                raise ValueError("too many elements in one record")
            node = _Node(tag)
            if stack:
                stack[-1].kids.append(node)
            stack.append(node)

    def end(tag: str) -> None:
        nonlocal depth, take
        text_here = "".join(texts.pop(depth, ()))
        depth -= 1
        if take:
            node = stack.pop()
            node.text = text_here
            if not stack:
                take = False
                if tag in tags:
                    found.append(make(node))
                    if len(found) > MAX_ENTRIES:
                        raise ValueError("too many entries")
                else:
                    about[tag] = node.text

    def text(chunk: str) -> None:
        nonlocal size
        if stack:
            size += len(chunk)
            if size > _MAX_TEXT:
                raise ValueError("oversized record")
            texts.setdefault(depth, []).append(chunk)

    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    parser.ExternalEntityRefHandler = refuse
    parser.StartElementHandler, parser.EndElementHandler = start, end
    parser.CharacterDataHandler = text
    try:
        parser.Parse(data, True)
    except expat.ExpatError as e:
        raise ValueError(f"not well-formed XML ({e})") from e
    return about, found


def _csv(data: bytes, columns: int) -> Iterator[list[str]]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("cp1252", errors="replace")
    good = bad = 0
    for row in csv.reader(io.StringIO(text.replace("\0", ""), newline="")):
        if len(row) == columns and row[0].strip().isdecimal():
            good += 1
            yield ["" if c.strip() == "-0-" else c for c in row]
        elif row and row != ["\x1a"]:               # the files end with Ctrl-Z
            bad += 1
    if bad > good // 100:
        raise ValueError(f"unexpected table ({bad} of {good + bad} rows unreadable)")


_WEAK_AKA = re.compile(r"\ba\.k\.a\. '(.{1,200}?)'(?=[;.]|$)")
_OFAC_KINDS = {"individual": "person", "vessel": "vessel", "aircraft": "aircraft", "": "entity"}


def parse_ofac(files: list[bytes]) -> tuple[str, list[Entry]]:
    sdn, alt, comments = files
    more: dict[str, list[str]] = defaultdict(list)
    size: Counter[str] = Counter()
    aliases: dict[str, list[str]] = defaultdict(list)
    for num, text in _csv(comments, 2):
        num = num.strip()
        size[num] += len(text) + 1
        if size[num] > _MAX_TEXT:
            raise ValueError("oversized record")
        more[num].append(text)
    for num, _, _, name, _ in _csv(alt, 5):
        aliases[num.strip()].append(name)
    for name, rows in (("SDN_COMMENTS.CSV", more), ("ALT.CSV", aliases)):
        if not rows:            # one always holds something: empty means that the download went wrong
            raise ValueError(f"no rows in {name}")
    out: list[Entry] = []
    for row in _csv(sdn, 12):
        if len(out) >= MAX_ENTRIES:
            raise ValueError("too many entries")
        num, kind = row[0].strip(), _OFAC_KINDS.get(row[2].strip().lower(), "entity")
        remarks = row[11] + "".join(more.pop(num, ()))       # cut at 1000 characters, in the middle of a word
        out.append(Entry(num, kind, [(row[1], False), *((n, False) for n in aliases.pop(num, ())),
                                     *((n, True) for n in _WEAK_AKA.findall(remarks))],
                         program=row[3], details=remarks, ids=_ids(remarks, ship=kind == "vessel")))
    return "", out


def parse_un(files: list[bytes]) -> tuple[str, list[Entry]]:
    def entry(r: _Node) -> Entry:
        full = " ".join(k.text.strip() for t in ("FIRST_NAME", "SECOND_NAME", "THIRD_NAME", "FOURTH_NAME")
                        for k in r.kids if k.tag == t and k.text.strip())
        names = [(full, False)]
        for tag in ("INDIVIDUAL_ALIAS", "ENTITY_ALIAS"):
            for a in r.all(tag):
                weak = a.get("QUALITY").lower() == "low"
                names += [(n, weak) for n in a.get("ALIAS_NAME").split("; ")]
        names.append((r.get("NAME_ORIGINAL_SCRIPT"), False))
        born = r.values("INDIVIDUAL_DATE_OF_BIRTH")
        note = r.get("COMMENTS1")
        return Entry(r.get("REFERENCE_NUMBER") or r.get("DATAID"),
                     "person" if r.tag == "INDIVIDUAL" else "entity", names,
                     program=r.get("UN_LIST_TYPE"), details=_details(born, r.values("NATIONALITY"), note),
                     ids=_ids(note, ship=r.tag == "ENTITY"))           # the UN lists ships as entities

    about, out = _records(files[0], "CONSOLIDATED_LIST", frozenset({"INDIVIDUAL", "ENTITY"}), entry)
    return next((v for k, v in about.items() if k.lower() == "dategenerated"), ""), out


def parse_uk(files: list[bytes]) -> tuple[str, list[Entry]]:
    def entry(r: _Node) -> Entry:
        kind = {"individual": "person", "ship": "vessel"}.get(r.get("IndividualEntityShip").lower(), "entity")
        names: list[tuple[str, bool]] = []
        for n in (n for block in r.all("Names") for n in block.kids if n.tag == "Name"):
            parts = {k.tag: k.text.strip() for k in n.kids}
            name = (" ".join(filter(None, (parts.get(f"Name{i}") for i in range(1, 7)))), "low" in
                    parts.get("AliasStrength", "").lower())
            names.insert(0 if parts.get("NameType", "").lower() == "primary name" else len(names), name)
        names += [(n.text, False) for n in r.all("NameNonLatinScript")]
        note = r.get("OtherInformation")
        ids = _ids(note, ship=kind == "vessel")
        for n in r.all("IMONumber"):
            if kind == "vessel" and (m := re.search(r"(?<!\d)\d{7}(?!\d)", n.text)):
                ids.add(f"imo:{m[0]}")
        return Entry(r.get("UniqueID"), kind, names, program=r.get("RegimeName"), ids=ids,
                     details=_details(r.values("DOB"), r.values("Nationality"), note))

    about, out = _records(files[0], "Designations", frozenset({"Designation"}), entry, "DateGenerated")
    return about.get("DateGenerated", ""), out


def _details(born: list[str], nationality: list[str], note: str) -> str:
    return "; ".join(filter(None, (born and "born " + ", ".join(born[:5]),
                                   nationality and "nationality " + ", ".join(nationality[:5]), note)))


def _iso(published: str) -> str:
    """The publisher's date as YYYY-MM-DD; the UK writes DD/MM/YYYY. "" when it is no date."""
    m = re.match(r"(\d{4})-(\d\d)-(\d\d)", published) or re.match(r"(\d\d)/(\d\d)/(\d{4})", published)
    if not m:
        return ""
    parts = [int(x) for x in m.groups()]
    y, mo, d = parts if len(m[1]) == 4 else reversed(parts)
    try:
        return dt.date(y, mo, d).isoformat()
    except ValueError:
        return ""


def _script(word: str) -> str:
    """LATIN, CYRILLIC, HANGUL, CJK ...; "" for digits."""
    return next((unicodedata.name(c, "").split(" ")[0] for c in word if c.isalpha()), "")


def _ident_kind(ident: str) -> str:
    return ident.partition(":")[0] if ":" in ident else "mmsi"


_OFAC = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/"
SOURCES: tuple[Source, ...] = (
    Source("ofac", "OFAC SDN", ((_OFAC + "SDN.CSV", 40_000_000), (_OFAC + "ALT.CSV", 20_000_000),
                                (_OFAC + "SDN_COMMENTS.CSV", 20_000_000)),
           ("sanctionslistservice.ofac.treas.gov",
            "wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com"), parse_ofac),
    Source("un", "UN", (("https://scsanctions.un.org/resources/xml/en/consolidated.xml", 30_000_000),),
           ("scsanctions.un.org", "unsolprodfiles.blob.core.windows.net"), parse_un),
    Source("uk", "UK", (("https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.xml", 80_000_000),),
           ("sanctionslist.fcdo.gov.uk",), parse_uk),
)


# ---------------------------------------------------------------- local files
_SCHEMA = """
CREATE TABLE meta(json TEXT NOT NULL);
CREATE TABLE entry(id INTEGER PRIMARY KEY, ref TEXT, kind TEXT, name TEXT, program TEXT, details TEXT);
CREATE TABLE name(id INTEGER PRIMARY KEY, entry INTEGER NOT NULL, text TEXT NOT NULL, weak INTEGER NOT NULL);
CREATE TABLE word(id INTEGER PRIMARY KEY, text TEXT NOT NULL UNIQUE, entries INTEGER NOT NULL);
CREATE TABLE post(word INTEGER, name INTEGER, PRIMARY KEY(word, name)) WITHOUT ROWID;
CREATE TABLE ident(value TEXT, entry INTEGER, PRIMARY KEY(value, entry)) WITHOUT ROWID;
"""


def lists_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "osint-os" / "lists"


def _path(source: Source) -> Path:
    return lists_dir() / f"{source.id}.sqlite"


def _build(meta: dict[str, Any], entries: Iterable[Entry]) -> bytes:
    """The SQLite file of one list, as bytes."""
    db = sqlite3.connect(":memory:")
    try:
        db.executescript(_SCHEMA)
        ids: dict[str, int] = {}
        seen: Counter[int] = Counter()
        kinds: Counter[str] = Counter()
        n_name = count = 0
        for e in entries:
            names = dict.fromkeys((t, w) for t, w in ((_clean(n), w) for n, w in e.names) if t)
            if not names or not e.ref:
                continue
            count += 1
            db.execute("INSERT INTO entry VALUES (?,?,?,?,?,?)", (
                count, _clean(e.ref, 60), e.kind, next(iter(names))[0], _clean(e.program, 200),
                _clean(e.details, 600)))
            in_entry: set[int] = set()
            for text, weak in list(names)[:MAX_NAMES]:
                n_name += 1
                db.execute("INSERT INTO name VALUES (?,?,?,?)", (n_name, count, text, weak))
                mine = {ids.setdefault(w, len(ids) + 1) for w in words(text)}
                db.executemany("INSERT INTO post VALUES (?,?)", ((w, n_name) for w in mine))
                in_entry |= mine
            seen.update(in_entry)
            kinds.update({_ident_kind(i) for i in e.ids})
            db.executemany("INSERT INTO ident VALUES (?,?)", ((i, count) for i in e.ids))
        if not count:
            raise ValueError("no entries in it")
        db.executemany("INSERT INTO word VALUES (?,?,?)", ((i, w, seen[i]) for w, i in ids.items()))
        scripts: Counter[str] = Counter()
        for w, i in ids.items():
            scripts[_script(w)] += seen[i]
        meta |= {"entries": count, "names": n_name, "idents": kinds, "scripts": scripts}
        db.execute("INSERT INTO meta VALUES (?)", (json.dumps(meta),))
        db.commit()
        return db.serialize()
    finally:
        db.close()


@contextlib.contextmanager
def _open(source: Source) -> Iterator[tuple[sqlite3.Connection, dict[str, Any]] | None]:
    """(database, meta) of a list, None when it was not downloaded; ModuleError when unusable."""
    path = _path(source)
    if not path.is_file():
        yield None
        return

    def unusable(e: Exception) -> ModuleError:
        return ModuleError(f"the local {source.label} list cannot be used ({e}); download it again: "
                           f"{UPDATE_COMMAND}")
    db = None
    try:
        try:
            # the file is never changed, only replaced
            db = sqlite3.connect(f"{path.absolute().as_uri()}?mode=ro&immutable=1", uri=True)
            db.execute("PRAGMA trusted_schema=OFF")
            meta = json.loads(db.execute("SELECT json FROM meta").fetchone()[0])
            if meta["format"] != FORMAT:
                raise ValueError("written by another version")
            meta["idents"], meta["scripts"] = dict(meta["idents"]), dict(meta["scripts"])
            meta = _age(meta)
        except (ValueError, KeyError, TypeError, RecursionError) as e:
            raise unusable(e) from e
        yield db, meta
    except sqlite3.Error as e:
        raise unusable(e) from e
    finally:
        if db is not None:
            db.close()


def _age(meta: dict[str, Any]) -> dict[str, Any]:
    """``age_days`` is negative when the download date lies in the future: the clock was wrong then or is
    wrong now, so the age is not known and the list counts as outdated."""
    seconds = time.time() - float(meta["retrieved_at"])
    days = 0 if -_CLOCK_SKEW <= seconds < 0 else int(seconds // 86400)
    return {**meta, "age_days": days, "outdated": not 0 <= days <= MAX_AGE_DAYS}


def as_of(meta: dict[str, Any]) -> str:
    """The date of the download and, when the list names one, the publisher's own."""
    return meta["list_date"] + (f", published {meta['published']}" if meta.get("published") else "")


def age_text(meta: dict[str, Any]) -> str:
    days = meta["age_days"]
    return f"{days} days old" if days >= 0 else "dated in the future (check the clock)"


def status() -> list[dict[str, Any]]:
    """One row per list: ``state`` is ok, outdated, missing or damaged."""
    out = []
    for s in SOURCES:
        row: dict[str, Any] = {"id": s.id, "list": s.label, "state": "missing"}
        try:
            with _open(s) as got:
                if got:
                    row |= {**got[1], "state": "outdated" if got[1]["outdated"] else "ok"}
        except ModuleError as e:
            row |= {"state": "damaged", "error": str(e)}
        out.append(row)
    return out


# ---------------------------------------------------------------- download
async def update_sanctions(config: Config, *, transport: httpx.AsyncBaseTransport | None = None,
                           say: Callable[[str], None] = lambda _: None) -> list[dict[str, Any]]:
    """Download every list; the rows of ``status()`` plus ``updated`` and, on failure, ``error``."""
    from .egress import EgressPolicy  # not at the top: slows every start of the CLI
    from .net import PolicyHttpClient, SharedNet
    ensure_private_dir(lists_dir())
    biggest = max(cap for s in SOURCES for _, cap in s.urls)
    shared = SharedNet(dataclasses.replace(config, max_body_bytes=biggest), transport=transport)
    errors: dict[str, str] = {}
    try:
        for s in SOURCES:
            say(s.label)
            policy = EgressPolicy(module="data lists", hosts=frozenset(s.hosts),
                                  allowed_ports=frozenset(config.allowed_ports),
                                  proxied=shared.proxied, via_proxy=shared.via_proxy)
            try:
                await _update(s, PolicyHttpClient(shared, policy, config.rate_per_host))
            except (ModuleError, EgressDenied, ValueError, csv.Error, OSError, sqlite3.Error) as e:
                errors[s.id] = _clean(str(e) or type(e).__name__, 500)
    finally:
        await shared.aclose()
    rows = status()
    for r in rows:
        r["updated"] = r["id"] not in errors
        if not r["updated"]:
            r["error"] = errors[r["id"]]
    return rows


async def _update(s: Source, http: PolicyHttpClient) -> None:
    files, about = [], []
    for url, cap in s.urls:
        r = await http.get(url, max_bytes=cap, timeout=300.0)
        if r.status != 200:
            raise ModuleError(f"unexpected HTTP status {r.status}")
        if r.truncated:
            raise ModuleError(f"larger than the limit of {cap // 1_000_000} MB")
        files.append(r.content)
        about.append({"url": url, "sha256": hashlib.sha256(r.content).hexdigest(), "size": len(r.content)})
    await asyncio.to_thread(_store, s, files, about)


def _store(s: Source, files: list[bytes], about: list[dict[str, Any]]) -> None:
    published, entries = s.parse(files)
    if len(entries) > MAX_ENTRIES:
        raise ValueError("too many entries")
    now = time.time()
    meta = {"format": FORMAT, "id": s.id, "list": s.label, "retrieved_at": now,
            "list_date": dt.datetime.fromtimestamp(now, dt.UTC).date().isoformat(),
            "published": _iso(published), "files": about}
    if len(files) > 1:              # each file must be whole, not only the first
        meta["lines"] = [f.count(b"\n") for f in files]
    data = _build(meta, entries)
    before: dict[str, Any] = {}
    with contextlib.suppress(ModuleError), _open(s) as old:
        before = old[1] if old else {}
    counts = [(k, meta[k], before.get(k, 0)) for k in ("entries", "names")]
    counts += [(f"lines in {u.rpartition('/')[2]}", new, had) for (u, _), new, had in
               zip(s.urls, meta.get("lines", ()), before.get("lines", ()), strict=False)]
    for what, new, had in counts:
        if new < had * _KEEP and (had - new > 5 or not what.startswith("lines")):    # some files are short
            raise ValueError(f"only {new} {what}, the copy here has {had}: it looks incomplete "
                             f"(to accept it, delete {_path(s)} and try again)")
    write_private(_path(s), data)


# ---------------------------------------------------------------- search
@dataclasses.dataclass(frozen=True, slots=True)
class Hit:
    score: int                      # 100 = same words or same identifier; still a candidate
    by: str                         # name | id
    matched_name: str
    ref: str
    kind: str
    name: str
    program: str
    details: str
    list_id: str
    list: str
    list_date: str
    published: str                  # the publisher's date, "" when the list names none


_KINDS = {"person": ("person",), "organization": ("entity",)}
_MIN_SCORE = 80                     # names that only overlap
_COMMON = 5                         # more entries than this hold all the words: the name says too little
_WHOLE_ONLY = 70                    # one word, or an alias the list itself calls weak
_ONE_WORD = 60                      # at most, when the one word asked for is only a part of the name
_LETTERS = "abcdefghijklmnopqrstuvwxyz"


def _spellings(word: str) -> set[str]:
    """Words one letter away: Viktor/Victor. Not the last a, e or o (Maria/Mario, Ivanov/Ivanova)."""
    if len(word) < 5 or not (word.isascii() and word.isalpha()):
        return set()
    cuts = [(word[:i], word[i:]) for i in range(1, len(word) + 1)]
    out = {a + b[1:] for a, b in cuts if b} | {a + b[1] + b[0] + b[2:] for a, b in cuts if len(b) > 1}
    out |= {a + c + b[n:] for a, b in cuts for c in _LETTERS for n in (0, 1) if len(b) >= n}

    def ending(a: str, b: str) -> bool:
        return a[:-1] in (b, b[:-1]) and a[-1] in "aeo"
    return {w for w in out if len(w) > 3 and w != word and not ending(w, word) and not ending(word, w)}


def _select(db: sqlite3.Connection, sql: str, values: Iterable[Any]) -> Iterator[tuple[Any, ...]]:
    """``sql`` ends with ``IN``; runs in pieces of 500 values."""
    vals = list(values)
    for i in range(0, len(vals), 500):
        part = vals[i:i + 500]
        yield from db.execute(f"{sql} ({','.join('?' * len(part))})", part)  # only "?" added


def _by_name(db: sqlite3.Connection, meta: dict[str, Any], query: tuple[str, ...],
             kinds: tuple[str, ...] | None) -> tuple[dict[int, tuple[int, str]], int]:
    """(entry -> (score, name in the list), number of entries left out because the name is common)."""
    known: dict[str, tuple[int, float]] = {}                    # word of the list -> (id, weight)
    near = {q: _spellings(q) if len(query) > 1 else set() for q in query}

    def weigh(entries: int) -> float:                           # rare words count more
        return math.log(1 + meta["entries"] / max(1, entries))

    def look_up(texts: set[str]) -> None:
        for wid, text, entries in _select(db, "SELECT id, text, entries FROM word WHERE text IN",
                                          texts - known.keys()):
            known[text] = (wid, weigh(entries))

    look_up(set(query).union(*near.values()))
    if len(query) == 1 and query[0] not in known:
        return {}, 0
    unknown = weigh(1)
    found: Counter[int] = Counter()
    for q in query:                                             # names that share a word, per query word
        mine = [known[w][0] for w in {q} | near[q] if w in known]
        found.update({n for (n,) in _select(db, "SELECT name FROM post WHERE word IN", mine)})
    need = min(2, len(query))
    names = [n for n, shared in found.items() if shared >= need]
    out: dict[int, tuple[int, str]] = {}
    loose: dict[int, tuple[int, str]] = {}
    qwords = set(query)
    rows = [(text, weak, eid, set(words(text))) for text, weak, eid, kind in _select(
        db, "SELECT n.text, n.weak, n.entry, e.kind FROM name n JOIN entry e ON e.id = n.entry WHERE n.id IN",
        names) if not kinds or kind in kinds]
    look_up(set().union(*(have for *_, have in rows)))
    for text, weak, eid, have in rows:
        if have == qwords:
            score = _WHOLE_ONLY if weak or (len(have) == 1 and not _full_cjk(query[0])) else 100
            into = out
        elif weak or len(have) == 1:
            continue
        elif len(query) == 1:
            part = known[query[0]][1]
            score, into = max(1, round(_ONE_WORD * 2 * part / (part + sum(known[w][1] for w in have)))), out
        else:
            left = have - qwords
            pairs: dict[str, tuple[str, float]] = {q: (q, 1.0) for q in qwords & have}
            for q in sorted(qwords - have):
                w = min(near[q] & left, default=None)
                if w is not None:
                    left.discard(w)
                    pairs[q] = (w, 1 - 1 / len(q))
            if len(qwords & have) > 1:                          # Anatolyevich / Anatolijevitch
                for q in sorted(qwords - pairs.keys()):
                    sim, w = max(((_alike(q, w), w) for w in left), default=(0.0, ""))
                    if sim >= 0.8:
                        left.discard(w)
                        pairs[q] = (w, sim)
            if len(pairs) < 2 or not any(sim == 1.0 for _, sim in pairs.values()):
                continue
            wq = sum(known[pairs[q][0] if q in pairs else q][1] if q in pairs or q in known else unknown
                     for q in qwords)
            wn = sum(known[w][1] for w in have)
            hit = sum(known[w][1] * sim for w, sim in pairs.values())
            overlap = 2 * hit / (wq + wn)
            inside = len(pairs) == len(qwords) or not left
            # Viktor Bout / BOUT, Viktor Anatolijevitch; every word asked for is there: never drop it unsaid
            if qwords <= have or (inside and overlap >= 0.6):
                score = min(99, round(50 * hit / min(wq, wn) + 50 * overlap))
                into = out if overlap * 100 >= _MIN_SCORE else loose
            elif overlap * 100 >= _MIN_SCORE:
                score, into = min(99, round(100 * overlap)), out
            else:
                continue
        if score > into.get(eid, (0, ""))[0]:
            into[eid] = (score, text)
    if len(loose.keys() | out.keys()) > _COMMON:
        return out, len(loose.keys() - out.keys())
    for eid, got in loose.items():
        out[eid] = max(out.get(eid, (0, "")), got)
    return out, 0


def _alike(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio() if min(len(a), len(b)) > 5 else 0.0


def _full_cjk(word: str) -> bool:
    return len(word) > 2 and _CJK.fullmatch(word) is not None


def _cannot_answer(meta: dict[str, Any], ident: str, query: tuple[str, ...]) -> bool:
    """True when the list (nearly) never carries this kind of identifier or this script, so that
    finding nothing says nothing."""
    if ident:
        return not meta["idents"].get(_ident_kind(ident))
    asked = {x for x in map(_script, query) if x}
    return bool(asked) and all(meta["scripts"].get(x, 0) * 1000 < meta["entries"] for x in asked)


def search(type_: str, value: str) -> dict[str, Any]:
    """Look ``value`` up in the local lists. ``{"lists": [meta + hits], "not_checked": [{list, reason}],
    "hits": [Hit], "left_out": n}``; reason is missing, damaged or unsupported. ``left_out`` counts
    entries that match but are not in ``hits``. Raises ModuleError when the text is no name."""
    ident = crypto_id(value) if type_ == "crypto_address" else value if type_ == "vessel" else ""
    query = () if ident else words(value[:MAX_NAME * 4])
    if not ident and (not query or len(query) > MAX_WORDS):
        raise ModuleError("this is not a name that can be looked up in a list (too long, or no letters)",
                          code="bad_input")
    lists, not_checked, hits, left_out = [], [], [], 0
    for s in SOURCES:
        try:
            with _open(s) as got:
                if got is None:
                    not_checked.append({"list": s.label, "reason": "missing"})
                    continue
                db, meta = got
                common = 0
                if ident:
                    found = {e: (100, name) for e, name in db.execute(
                        "SELECT e.id, e.name FROM ident i JOIN entry e ON e.id = i.entry WHERE i.value = ?",
                        (ident,))}
                else:
                    found, common = _by_name(db, meta, query, _KINDS.get(type_))
                best = sorted(found.items(), key=lambda kv: (-kv[1][0], kv[0]))
                mine = []
                for eid, (score, text) in best[:MAX_PER_LIST]:
                    row = db.execute("SELECT ref, kind, name, program, details FROM entry WHERE id = ?",
                                     (eid,)).fetchone()
                    mine.append(Hit(score, "id" if ident else "name", text, *row, s.id, s.label,
                                    meta["list_date"], meta["published"]))
        except ModuleError:                         # one damaged file does not hide the other lists
            not_checked.append({"list": s.label, "reason": "damaged"})
            continue
        if not found and not common and _cannot_answer(meta, ident, query):
            not_checked.append({"list": s.label, "reason": "unsupported"})
            continue
        lists.append({**meta, "hits": len(mine)})
        hits += mine
        left_out += len(best[MAX_PER_LIST:]) + common
    return {"lists": lists, "not_checked": not_checked, "left_out": left_out,
            "hits": sorted(hits, key=lambda h: -h.score)}
