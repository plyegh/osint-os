"""Hides phone numbers, e-mail addresses and names in everything a report is made of (contract G3, ``mask``).

``Redactor(known, mask, lang).tree(data)`` replaces every occurrence with a numbered word: ``[phone 1]``,
``[e-mail 2]``, ``[name 3]``; the same subject has the same number, so relations stay readable.

* Phones and e-mail addresses: the items of the case in any way of writing (national, international, with
  other separators, percent-encoded, full-width digits, ``name (at) host``), and what has the clear form
  of one.
* Names: the values of ``person`` and ``username`` items, the family name first or last, joined or apart.
  A name in another script, a nickname or the given name alone is not known here.

How it finds them: the text is folded (percent and HTML escapes read, case, accents and invisible characters
dropped) with a map back to the original, then only its letters and digits are compared with those of the
known values; the characters between and around a hit decide whether it is one. Words that also mean something
else ("mark", "news") are hidden where they stand for the person only, see ``_COMMON``.
"""
from __future__ import annotations

import hashlib
import html
import re
import unicodedata
from bisect import bisect_left
from collections.abc import Iterable
from dataclasses import dataclass, field
from itertools import count
from typing import Any

from .detect import _DASH, INVISIBLE
from .entities import ENTITY_TYPES, LEVEL_ORDER, RELATION_KINDS

LABELS = {"phone": ("phone", "전화"), "email": ("e-mail", "이메일"), "name": ("name", "이름")}
_KIND_OF = {"phone": "phones", "email": "emails", "person": "names", "username": "names"}
_KEY = 4                        # characters of a value that are looked up first
_LONGEST = 100                  # characters of a value that are compared at once, the rest one by one
_CACHED = 50_000

# --------------------------------------------------------------------------- words that are not hidden
# Fixed words of our own records, in the fields and keys where they stand.
_OURS = frozenset(ENTITY_TYPES | RELATION_KINDS | LEVEL_ORDER.keys()) | frozenset("""
open confirmed rejected check info warning error debug ok partial cancelled interrupted running
nothing_to_run nothing found not_checked failed added removed changed untrusted analyst run note evidence
module.start module.finish module.error module.skip input cli gui system phones emails names summary
findings unchecked notes changes method values log contact date place person direct tor tor-strict
missing damaged unsupported id offline blocked rate_limited timeout needs_key not_installed bad_input
no_result private_not_sent list_missing list_damaged list_unsupported text_too_long name_too_common
incomplete local proxy unknown stopped empty_answer
""".split())
_FIELDS = frozenset("type kind status severity trust level level_max module source sources actor action code "
                    "reason outcome group sha256 number run_id sections appendix mask modules".split())
_FIXED = re.compile(r"(?:infra|person|media)\.[a-z0-9_]+|E[0-9]+|[0-9a-f]{16}|[0-9a-f]{32}|[0-9a-f]{64}")
# Names and account names that are also words: "Mark", "news". Hidden as "Mark" (a person), "@news",
# "username:news", "x.com/news" and where the text is nothing else, but not in "mark the place".
_COMMON = _OURS | frozenset("""
the and for you are was not but all any can had her his one our out who did its let she too use may will
mark grace hope faith joy rose lily ivy bill bob rob jack frank art gene dean dale glen brook lane hill
rich grant chase drew miles pat sue ray jay guy max summer autumn april june august sunny young long king
price page park woods stone wood brown black white green gray grey bell cook baker smart strong best love
star sky ocean river lake admin administrator root user users guest test tests testing demo info help
support contact sales news mail email web www site home blog shop store pages post posts photo photos
image images video videos file files map maps data link links http https html json api app apps com org
net me my new old name names phone number address team staff office service services official public
private group world city country korea seoul japan china unknown none null true false yes no text title
author report case item value key list time dates place places state
""".split())
_TITLES = frozenset("""
mr mrs ms miss dr prof sir madam jr sr phd md esq 씨 님 군 양 대표 이사 부장 차장 과장 팀장 사장 회장
교수 기자 의원 박사 선생 선생님 본인 가명 실종자 피해자 용의자 의뢰인 보호자 목격자 신고자 담당자 작성자
고객 대표이사 형사 경위 경감 경사 변호사 의사 남 여 남성 여성
""".split())
_SURNAMES = frozenset("김이박최정강조윤장임한오서신권황안송전홍유고문양손배백허남심노하곽성차주우구민류"
                      "나진지엄채원천방공현함변염여추도소석선설마길연위표명기반왕금옥육인맹제모탁국어은편용")
# What follows a Korean name of two syllables; anything else makes it a part of a longer word.
_AFTER_NAME = re.compile(r"(?:씨|님|군|양|은|는|이|가|을|를|의|에게|에게서|께서|께|와|과|도|만|로"
                         r"|으로|랑|이랑|아|야"
                         r"|이다|입니다|이며|이고|한테|씨는|씨가|씨를|씨의|씨와|씨도|님이|님은|님의|님을"
                         r"|이라는|라는)(?![가-힣])")

# --------------------------------------------------------------------------- folding
_UNIT = re.compile(r"(?P<pct>(?:%(?:25)*[0-9A-Fa-f]{2})+)"
                   r"|(?P<ent>&(?:amp;)*(?:\#[0-9]{1,7}|\#[xX][0-9a-fA-F]{1,6}|[a-zA-Z]{2,12});)"
                   r"|(?P<esc>(?<!\\)\\+(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[nrt](?![a-z])))", re.ASCII)
_BYTE = re.compile(r"%(?:25)*([0-9A-Fa-f]{2})", re.ASCII)
_JAMO = re.compile("[\u1100-\u1112][\u1161-\u1175][\u11a8-\u11c2]?")
_MARKS = re.compile("[\u0300-\u036f]")
# Outside these a character may have another form that means the same.
_ODD = re.compile("[^\t\n\r -~가-힣\u4e00-\u9fff\u3041-\u3096\u30a1-\u30fa·…–—“”‘’•「」『』、。]")
_SPACE_ESC = {"n": "\n", "r": "\r", "t": "\t"}

Spans = tuple[list[int], list[int]]         # where each folded character begins and ends in the original
Hit = tuple[int, int, str, str]             # begin, end, kind, subject


def _bytes_to_text(raw: bytes) -> str:
    for enc in ("utf-8", "cp949"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            pass
    return raw.decode("latin-1")


def _unescape(text: str) -> tuple[str, Spans | None]:
    if not any(c in text for c in "%&\\") or not _UNIT.search(text):
        return text, None
    out: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    last = 0

    def put(chars: str, a: int, b: int) -> None:
        out.append(chars)
        starts.extend([a] * len(chars))
        ends.extend([b] * len(chars))

    def plain(a: int, b: int) -> None:
        out.append(text[a:b])
        starts.extend(range(a, b))
        ends.extend(range(a + 1, b + 1))

    for m in _UNIT.finditer(text):
        plain(last, m.start())
        last = m.end()
        if m["pct"]:
            parts = list(_BYTE.finditer(text, m.start(), m.end()))
            raw = bytes(int(p[1], 16) for p in parts)
            chars = _bytes_to_text(raw)
            enc = next((e for e in ("utf-8", "cp949") if _encodes(chars, e, raw)), "latin-1")
            i = 0
            for c in chars:
                n = len(c.encode(enc))
                put(c, parts[i].start(), parts[i + n - 1].end())
                i += n
        elif m["ent"]:
            named = "&" + m[0].rpartition("&")[2].replace("amp;", "")
            put(html.unescape(named) if named != "&" else "&", *m.span())
        else:
            esc = m[0].lstrip("\\")
            put(_SPACE_ESC.get(esc) or chr(int(esc[1:], 16)), *m.span())
    plain(last, len(text))
    return "".join(out), (starts, ends)


def _encodes(chars: str, enc: str, raw: bytes) -> bool:
    try:
        return chars.encode(enc) == raw
    except UnicodeEncodeError:
        return False


def _fold_char(c: str) -> str:
    """The plain form of one character; "" for a mark or an invisible one."""
    if ord(c) in INVISIBLE or c in "\u00ad\u200c\u200d\u2060":
        return ""
    if c.isdecimal():
        return str(unicodedata.decimal(c))
    if "가" <= c <= "힣":
        return c
    return unicodedata.normalize("NFKC", _MARKS.sub("", unicodedata.normalize("NFKD", c))).casefold()


def fold(text: str) -> tuple[str, Spans | None]:
    """(folded text, map to the original); None for the map when every character is still in its place."""
    s, spans = _unescape(text)
    if not _ODD.search(s):
        return s.lower(), spans
    known: dict[str, str] = {}
    out: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        j = i + 1
        if "\u1100" <= c <= "\u1112" and (m := _JAMO.match(s, i)):      # a Mac writes file names like that
            f, j = unicodedata.normalize("NFC", m[0]), m.end()
        elif (f := known.get(c)) is None:                               # type: ignore[assignment]
            f = known[c] = _fold_char(c)
        a, b = (i, j) if spans is None else (spans[0][i], spans[1][j - 1])
        if f:
            out.append(f)
            starts.extend([a] * len(f))
            ends.extend([b] * len(f))
        elif ends:
            ends[-1] = b                # an accent goes with its letter
        i = j
    return "".join(out), (starts, ends)


_NOT_ALNUM = re.compile(r"[\W_]+")


def _compact(folded: str) -> str:
    return _NOT_ALNUM.sub("", folded)


def _script(c: str) -> str:
    """hangul | han (Chinese and Japanese, written without spaces) | digit | letter | ""."""
    if "가" <= c <= "힣":
        return "hangul"
    if "\u3040" <= c <= "\u30ff" or "\u3400" <= c <= "\u9fff":
        return "han"
    return "digit" if c.isdecimal() else "letter" if c.isalnum() else ""


# --------------------------------------------------------------------------- what is known
@dataclass(slots=True)
class _Value:
    """One way of writing a known value, as its letters and digits."""
    kind: str                   # phone | email | name | hash
    subject: str                # the same for all the ways of writing one subject
    whole: str                  # all letters and digits
    breaks: frozenset[int] = frozenset()        # name: where something may stand between them
    exact: str = ""             # username: the folded value itself, punctuation included
    apart: bool = False         # name: only when something stands at a break
    common: bool = False        # also an ordinary word
    person: bool = False
    joined: bool = False        # clear enough to be hidden inside a longer word
    calling: str = ""           # phone: calling code


@dataclass(slots=True)
class _Index:
    """Finds the known values in the letters and digits of a text."""
    keys: dict[int, dict[str, set[int]]] = field(default_factory=dict)      # key length -> key -> lengths
    values: dict[str, list[_Value]] = field(default_factory=dict)
    ordered: list[str] = field(default_factory=list)

    def add(self, v: _Value) -> None:
        if not v.whole:
            return
        part = v.whole[:_LONGEST]
        k = min(_KEY, len(part))
        self.keys.setdefault(k, {}).setdefault(part[:k], set()).add(len(part))
        self.values.setdefault(part, []).append(v)

    def places(self, text: str) -> list[int]:
        out: list[int] = []
        for k, table in self.keys.items():
            out += [i for i in range(len(text) - k + 1) if text[i:i + k] in table]
        return sorted(set(out))

    def at(self, text: str, i: int) -> Iterable[tuple[int, _Value]]:
        """(end, value) of everything that fits at ``i``, the longest first."""
        lengths = {n for k, table in self.keys.items() for n in table.get(text[i:i + k], ())
                   if len(text) - i >= k}
        for n in sorted(lengths, reverse=True):
            for v in self.values.get(text[i:i + n], ()) if len(text) - i >= n else ():
                end = i + n
                while end - i < len(v.whole) and end < len(text) and text[end] == v.whole[end - i]:
                    end += 1
                yield end, v

    def starts_with(self, part: str) -> _Value | None:
        if not self.ordered:
            self.ordered = sorted(self.values)
        i = bisect_left(self.ordered, part)
        return self.values[self.ordered[i]][0] if i < len(self.ordered) and self.ordered[i].startswith(
            part) else None


def _calling_codes() -> frozenset[str]:
    from ..modules.person.phone import CALLING_CODES  # late: loads the modules
    return frozenset(CALLING_CODES)


_CUT_AT = frozenset({200, 300, 500, 1000, 2000, 4000, 4096})        # lengths our own code cuts texts to
_GAP = 3                        # characters between the parts of a name or an address
_PHONE_GAP = 5
_HEX_RUN = re.compile(r"[0-9a-f]{32,}")
_SPACED = re.compile(r"[^\w]{0,3}[@＠][^\w]{0,3}|\W{0,3}[\[({<]\W{0,2}[\])}>]?\W{0,3}"
                     r"|\s{1,3}|\W{0,2}[|,;:]\W{0,2}")
_SEP = rf"[\s()./{_DASH}]"
_ITEM = re.compile(r"(?:username|person|account(?::\w+)?):$")
_PATH = re.compile(r"//[^/\s]+/(?:@|u/|user/|users/|in/|profile/)?$")

# An e-mail address nobody has added as an item. In an address (percent signs are read by then) "=" and "/"
# stand in front of it, so they are not taken as a part.
_AT = re.compile(r"@|\s?[\[({<]\s?(?:at|@|골뱅이)\s?[\])}>]\s?")
_LOCAL = re.compile(r"(?:\"[^\"\n]{1,64}\"|[\w.+\-!#$*^~'%]{1,64})\Z")
_HOST = re.compile(r"(?:[\w\-]{1,63}(?:\.|\s?[\[({<]\s?(?:dot|\.|점)\s?[\])}>]\s?)){1,8}"
                   r"(?:[a-z][a-z0-9\-]{1,62}|[^\W\d_a-z][^\W_a-z]{1,62})")
_BRACKETS = re.compile(r"\s?[\[({<]\s?(\w+|\.)\s?[\])}>]\s?")
_EMAIL_CUT = re.compile(r"[\w.+\-]{1,64}@[\w.\-]*…?$")
# Phone numbers nobody has added: only forms that are hardly anything else.
_EDGE_L, _EDGE_R = r"(?<![0-9a-z])(?<![0-9][.,\-])", r"(?![0-9a-z])"
_PHONES = tuple(re.compile(p) for p in (
    rf"(?<![0-9a-z])\+(?![0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}t)[1-9](?:{_SEP}{{0,3}}[0-9]){{6,14}}(?![0-9])",
    rf"{_EDGE_L}(?:82{_SEP}{{0,2}})?\(?0(?:2|[3-6][1-5]|70|50[0-9]?|80|1[016789])\)?{_SEP}{{1,3}}[0-9]{{3,4}}{_SEP}{{1,3}}[0-9]{{4}}"
    + _EDGE_R,
    rf"{_EDGE_L}(?:01[016789][0-9]{{7,8}}"
    rf"|0?0?82{_SEP}{{0,2}}0?1[016789]{_SEP}{{0,2}}[0-9]{{3,4}}{_SEP}{{0,2}}[0-9]{{4}}){_EDGE_R}",
    rf"{_EDGE_L}(?:1{_SEP})?(?:\([2-9][0-9]{{2}}\)\s?[0-9]{{3}}[.\- ]"
    rf"|[2-9][0-9]{{2}}([.\-])[0-9]{{3}}\1)[0-9]{{4}}{_EDGE_R}",
    r"(?<=wa\.me/)\+?[0-9]{7,15}|(?<=phone=)\+?[0-9]{7,15}|(?<=tel:)\+?[0-9][0-9().\-]{5,23}[0-9]"))
_PHONE_WORD = re.compile(r"(?:\b(?:tel|telephone|phone|mobile|cell|fax|whatsapp)"
                         r"|전화|휴대폰|휴대전화|핸드폰|연락처|팩스)"
                         r"(?:\s?(?:no|number|번호))?\W{0,5}(\(?[0-9](?:[\s()./\-]{0,3}[0-9]){6,14})(?![0-9])")
_PHONE_FIELD = re.compile(r"\b(?:tel|telephone|phone|mobile|cell|fax|whatsapp)\b"
                          r"|전화|휴대폰|핸드폰|연락처|팩스", re.IGNORECASE)
_BARE_PHONE = re.compile(rf"\s*\+?\(?[0-9](?:{_SEP}{{0,3}}[0-9]){{6,14}}\s*")
_DECIMAL = re.compile(r"\+?[0-9]{1,3}\.[0-9]{3,}")
_DATE = re.compile(r"(?:19|20)[0-9]{2}[./\-\s]")


class Redactor:
    """``known``: (type, value) of the items of the case, in the order in which they get their numbers."""

    def __init__(self, known: Iterable[tuple[str, str]], mask: Iterable[str], lang: str = "en") -> None:
        self.mask = frozenset(mask)
        self._ko = lang == "ko"
        self._codes = _calling_codes() if "phones" in self.mask else frozenset()
        self._numbers: dict[tuple[str, str], str] = {}
        self._counts = {k: count(1) for k in LABELS}
        self._index = _Index()
        self._exact: dict[str, tuple[str, str]] = {}        # folded value -> (kind, subject)
        self._cache: dict[str, str] = {}
        for type_, value in known:
            if _KIND_OF.get(type_) in self.mask:
                self._learn(type_, value)

    # ----------------------------------------------------------------- known values
    def _learn(self, type_: str, value: str) -> None:
        folded = fold(value)[0].strip()
        whole = _compact(folded)
        kind = {"phone": "phone", "email": "email"}.get(type_, "name")
        if len(value) > 200:                # its id holds the hash instead of the value
            self._hash(kind, whole, value, ("sha256",))
        if type_ == "phone":
            digits = "".join(c for c in folded if c.isdecimal())
            national, code = self._national(digits, folded.startswith("+"))
            self._exact[folded] = ("phone", national)
            self._index.add(_Value("phone", national, national, calling=code))
        elif type_ == "email":
            self._exact[folded] = ("email", folded)
            local, _, host = folded.partition("@")
            a, h = _compact(local), _compact(host)
            at = len(a)
            dotted = _compact(host.replace(".", " dot "))
            for w, brk in ((a + h, at), (a + "at" + h, at), (a + "at" + dotted, at)):
                self._index.add(_Value("email", folded, w, frozenset({brk})))
            for v in dict.fromkeys((value.strip(), value.strip().lower())):
                self._hash("email", folded, v, ("md5", "sha1", "sha256"))
        else:
            self._exact[folded] = ("name", whole or folded)
            if type_ == "username":
                self._index.add(_Value(
                    "name", whole, whole, exact=folded.strip("@"), common=_is_common(folded, folded),
                    joined=len(whole) >= 6 and not folded.isalpha() and not whole.isdecimal()))
            else:
                for v in _person(folded, whole):
                    self._index.add(v)

    def _hash(self, kind: str, subject: str, value: str, names: tuple[str, ...]) -> None:
        """A gravatar address holds the hash of an e-mail address: whoever guesses it can check the guess."""
        for name in names:
            digest = hashlib.new(name, value.encode(), usedforsecurity=False).hexdigest()
            self._index.add(_Value("hash", f"{kind}\0{subject}", digest))

    def _national(self, digits: str, international: bool) -> tuple[str, str]:
        """(number without calling code and leading zeros, calling code)"""
        code = ""
        if international or digits.startswith("00"):
            digits = digits.lstrip("0")
            code = next((digits[:n] for n in (3, 2, 1) if digits[:n] in self._codes), "")
            digits = digits[len(code):]
        elif digits.startswith("82") and len(digits) >= 11:         # "821012345678" in a messenger link
            code, digits = "82", digits[2:]
        return digits.lstrip("0") or digits, code

    def _name(self, kind: str, subject: str) -> str:
        if kind == "hash":
            kind, _, subject = subject.partition("\0")
        key = (kind, subject)
        if key not in self._numbers:
            self._numbers[key] = f"[{LABELS[kind][self._ko]} {next(self._counts[kind])}]"
        return self._numbers[key]

    # ----------------------------------------------------------------- a text
    def text(self, text: str, *, phone: bool = False) -> str:
        """``text`` with everything hidden. ``phone``: it stands in a field for a phone number."""
        if not text or not self.mask:
            return text
        if not phone and (known := self._cache.get(text)) is not None:
            return known
        folded, spans = fold(text)
        found = self._known(folded, text, spans) + self._clear_forms(folded, phone)
        out = self._replace(text, folded, found, spans) if found else text
        if not phone and len(text) <= 300:
            if len(self._cache) >= _CACHED:
                self._cache.clear()
            self._cache[text] = out
        return out

    def _replace(self, text: str, folded: str, found: list[Hit], spans: Spans | None) -> str:
        found.sort(key=lambda f: (f[0], -f[1]))
        chosen: list[Hit] = []
        rest: list[Hit] = []
        for f in found:
            (rest if chosen and f[0] < chosen[-1][1] else chosen).append(f)
        # "Doe Smith" in "John Doe Smith": what the first hit has left over goes, too. In "John Doe, John Doe"
        # nothing is left over of "Doe, John".
        covered = {i for a, b, *_ in chosen for i in range(a, b)} if rest else set()
        chosen += [f for f in rest if any(i not in covered and folded[i].isalnum()
                                          for i in range(f[0], f[1]))]
        merged: list[Hit] = []
        for f in sorted(chosen, key=lambda f: (f[0], -f[1])):
            if merged and f[0] < merged[-1][1]:
                a, b, kind, subject = merged[-1]
                if f[1] - f[0] > b - a:         # named after the longer one
                    kind, subject = f[2:]
                merged[-1] = (a, max(b, f[1]), kind, subject)
            else:
                merged.append(f)
        out, last = [], 0
        for a, b, kind, subject in merged:
            begin, end = (a, b) if spans is None else (spans[0][a], spans[1][b - 1])
            begin = max(begin, last)
            out += [text[last:begin], self._name(kind, subject)]
            last = max(end, last)
        return "".join(out) + text[last:]

    def _known(self, folded: str, text: str, spans: Spans | None) -> list[Hit]:
        """(begin, end, kind, subject) of the known values in a folded text."""
        if (whole := self._exact.get(folded.strip())) and folded.strip():
            return [(0, len(folded), *whole)]
        small = _compact(folded)
        found: list[Hit] = []
        places = self._index.places(small)
        where = [i for i, c in enumerate(folded) if c.isalnum()] if places else []
        for i in places:
            for end, v in self._index.at(small, i):
                hit = self._fits(v, folded, where[i:end], text, spans, end - i == len(v.whole))
                if hit:
                    found.append((*hit, v.kind, v.subject))
                    break
        if small and (folded.endswith("…") or len(text) in _CUT_AT):
            found += self._cut_off(folded, small)
        return found

    def _cut_off(self, folded: str, small: str) -> list[Hit]:
        """A value of which only the beginning was left when the text was cut."""
        where = [i for i, c in enumerate(folded) if c.isalnum()]
        for i in range(max(0, len(small) - 64), len(small)):
            part = small[i:]
            if len(part) < (2 if _script(part[0]) == "hangul" else 4):
                break
            a = where[i]
            if a and _script(folded[a - 1]) == _script(part[0]) and not part[0].isdecimal():
                continue
            v = self._index.starts_with(part)
            if v is not None and v.kind != "hash":
                return [(a, where[-1] + 1, v.kind, v.subject)]
        return []

    def _fits(self, v: _Value, folded: str, at: list[int], text: str, spans: Spans | None,
              complete: bool) -> tuple[int, int] | None:
        a, b = at[0], at[-1] + 1
        if not complete:
            return None
        gaps = {n: at[n] - at[n - 1] - 1 for n in range(1, len(at)) if at[n] - at[n - 1] > 1} \
            if b - a > len(at) else {}
        before, after = folded[a - 1:a], folded[b:b + 1]
        if v.kind == "hash":
            return None if gaps or before.isalnum() or after.isalnum() else (a, b)
        if v.kind == "email":
            return self._email_fits(v, folded, at, gaps, before, after)
        if any(m.start() < b and m.end() > a for m in _HEX_RUN.finditer(folded, max(0, a - 128), b + 128)):
            return None                     # a checksum, not a number or a name
        if v.kind == "phone":
            return self._phone_fits(v, folded, a, b, gaps)
        if v.exact:
            lead = len(v.exact) - len(v.exact.lstrip("._-"))
            a, b = a - lead, a - lead + len(v.exact)
            if a < 0 or folded[a:b] != v.exact:
                return None
            before, after = folded[a - 1:a], folded[b:b + 1]
        elif not _gaps_fit(v, gaps):
            return None
        if v.common:
            upper = text[a if spans is None else spans[0][a]].isupper()
            if v.person and upper and not before.isalnum() and not after.isalnum():
                return a, b
            quoted = before in ('"', "'", "“", "‘", "`") and after in ('"', "'", "”", "’", "`") and before
            profile = before in ("/", "@") and after in ("", "/", "?", "&", "#", " ") and _PATH.search(
                folded[max(0, a - 300):a])
            entity = before == ":" and _ITEM.search(folded[max(0, a - 80):a])
            return (a, b) if quoted or profile or entity or before == "@" and not after.isalnum() else None
        return (a, b) if _stands_alone(v, folded, a, b, before, after, bool(gaps)) else None

    @staticmethod
    def _email_fits(v: _Value, folded: str, at: list[int], gaps: dict[int, int], before: str,
                    after: str) -> tuple[int, int] | None:
        cut, = v.breaks
        if any(g > (_PHONE_GAP if n == cut else _GAP) for n, g in gaps.items()) or before.isalnum() \
                or _script(after) in ("letter", "digit"):
            return None
        between = folded[at[cut - 1] + 1:at[cut]] if 0 < cut < len(at) else "@"
        spelled = len(at) != len(_compact(v.subject))           # "name at host dot com"
        return (at[0], at[-1] + 1) if spelled and between or _SPACED.fullmatch(between) else None

    def _phone_fits(self, v: _Value, folded: str, a: int, b: int,
                    gaps: dict[int, int]) -> tuple[int, int] | None:
        short = len(v.whole) < 7
        if any(g > (0 if short else _PHONE_GAP) for g in gaps.values()) or folded[b:b + 1].isdecimal():
            return None
        run = a
        while run and a - run < 9 and folded[run - 1].isdecimal():
            run -= 1
        lead = folded[run:a].removeprefix("00").removeprefix("011")
        code = lead.removesuffix("0") if lead != "0" else ""
        if code and not {code, lead} & self._codes or run and folded[run - 1].isdecimal():
            return None
        if short and (lead not in ("", "0", v.calling, v.calling + "0") or folded[run - 1:run] in (".", ",",
                                                            "-", "/") or folded[b:b + 1] in (".", ",", "-",
                                                            "/")
                      or _script(folded[run - 1:run]) == "letter"):
            return None
        code = v.calling or r"[1-9][0-9]{0,2}"
        head = re.search(rf"(?:(?:\+|(?<![0-9])(?:00|011)){_SEP}{{0,3}}{code}|(?<![0-9]){v.calling or 'x'}|)"
                         rf"{_SEP}{{0,3}}\(?0?\)?{_SEP}{{0,3}}$", folded[max(0, run - 14):run])
        if head and any(c.isdecimal() for c in head[0]):
            run -= len(head[0].lstrip(" \t\n./-"))
        elif folded[run - 1:run] == "+":
            run -= 1
        return run, b

    def _clear_forms(self, folded: str, phone: bool) -> list[Hit]:
        out: list[Hit] = []
        if "emails" in self.mask:
            for at in _AT.finditer(folded):
                local = _LOCAL.search(folded, max(0, at.start() - 66), at.start())
                host = _HOST.match(folded, at.end())
                if local and host:
                    a = local.start() + len(local[0]) - len(local[0].lstrip("'*.-~"))
                    out.append((a, host.end(), "email",
                                folded[a:at.start()] + "@" + _BRACKETS.sub(".", host[0])))
            if folded.endswith("…") or len(folded) in _CUT_AT:
                out += [(*m.span(), "email", m[0]) for m in _EMAIL_CUT.finditer(folded)]
        if "phones" in self.mask:
            if phone and _BARE_PHONE.fullmatch(folded) and not _DATE.match(folded):
                out.append((0, len(folded), "phone", self._number(folded)))
            for rx in (*_PHONES, _PHONE_WORD):
                for m in rx.finditer(folded):
                    a, b = m.span(1) if rx is _PHONE_WORD else m.span()
                    dated = rx is _PHONE_WORD and _DATE.match(folded, a)
                    if not dated and not _DECIMAL.fullmatch(folded, a, b):
                        out.append((a, b, "phone", self._number(folded[a:b])))
        return out

    def _number(self, shown: str) -> str:
        digits = "".join(c for c in shown if c.isdecimal())
        return self._national(digits, shown.lstrip(" (").startswith("+"))[0]

    # ----------------------------------------------------------------- nested data
    def tree(self, v: Any, key: str = "") -> Any:
        """Every text in nested dicts and lists, keys included. Lists are changed in place: a whole case
        would be in memory twice."""
        if isinstance(v, str):
            if key in _FIELDS and (v in _OURS or _FIXED.fullmatch(v)):
                return v
            return self.text(v, phone="phones" in self.mask and bool(_PHONE_FIELD.search(key)))
        if isinstance(v, dict):
            out: dict[Any, Any] = {}
            labelled = v.get("group") == "contact" and isinstance(v.get("label"), str)
            for k, x in v.items():
                new = k if not isinstance(k, str) or k in _OURS or k in _FIELDS else self.text(k)
                if new in out and new != k:         # two numbers that look the same now
                    new = next(f"{new} ({n})" for n in count(2) if f"{new} ({n})" not in out)
                out[new] = self.tree(x, v["label"] if labelled and k == "value" else str(k))
            return out
        if isinstance(v, list):
            for i, x in enumerate(v):
                v[i] = self.tree(x, key)
            return v
        if isinstance(v, tuple):
            return tuple(self.tree(x, key) for x in v)
        if isinstance(v, int) and not isinstance(v, bool) and abs(v) >= 1_000_000:      # a number as a number
            shown = str(v)
            hidden = self.text(shown, phone="phones" in self.mask and bool(_PHONE_FIELD.search(key)))
            return v if hidden == shown else hidden
        return v


# --------------------------------------------------------------------------- names
def _is_common(folded: str, whole: str) -> bool:
    if folded in _COMMON or whole in _COMMON:
        return True
    if whole.isdecimal():
        return len(whole) < 6
    return len(whole) < (3 if _script(whole[:1]) in ("letter", "digit", "") else 2)


def _person(folded: str, whole: str) -> list[_Value]:
    """The ways of writing one name: "Kim Min-su", "Min-su Kim", "김민수 (Kim Minsu)"."""
    main, *rest = [p for p in re.split(r"[()\[\]/|;]", folded) if p.strip()] or [folded]
    parts = []
    for part in (main, *rest):
        # a name in two scripts is two names
        runs = [r.strip() for r in re.findall(r"[가-힣][가-힣\s·]*|[^가-힣]+", part) if _compact(r)]
        parts += [(r, part is main) for r in runs]
    out: list[_Value] = []
    for text, first in parts:
        tokens = [t for t in _NOT_ALNUM.split(text) if t]
        while len(tokens) > 1 and tokens[0] in _TITLES:
            del tokens[0]
        while len(tokens) > 1 and tokens[-1] in _TITLES:
            del tokens[-1]
        joined = "".join(tokens)
        hangul = _script(joined[0]) == "hangul"
        # what stands in brackets or in another script may be a job or a company
        if not (first and text is parts[0][0]) and not (
                len(joined) == 3 and joined[0] in _SURNAMES and joined not in _TITLES if hangul
                else len(tokens) > 1 and all(len(t) > 1 for t in tokens)):
            continue
        out += _orders(tokens, joined, whole, hangul)
    return out


def _orders(tokens: list[str], joined: str, subject: str, hangul: bool) -> list[_Value]:
    def value(parts: list[str], *, apart: bool = False) -> _Value:
        w = "".join(parts)
        breaks, n = set(), 0
        for p in parts[:-1]:
            n += len(p)
            breaks.add(n)
        if len(parts) == 1 and 2 <= len(w) <= 4 and _script(w[0]) in ("hangul", "han"):
            breaks |= {1, 2} if len(w) == 4 else {1}        # after the family name
        return _Value("name", subject, w, frozenset(breaks), apart=apart, person=True,
                      common=len(parts) == 1 and _is_common(w, w), joined=len(parts) > 1 and len(w) >= 8)

    out = [value(tokens)]
    if hangul:
        if 3 <= len(joined) <= 4:
            out.append(value([joined[1:], joined[0]], apart=True))      # the given name first
    elif len(tokens) > 1:
        out += [value([tokens[-1], *tokens[:-1]]), value([*tokens[1:], tokens[0]])]
        if len(tokens) > 2 and len(tokens[0]) > 1 and len(tokens[-1]) > 1:
            out += [value([tokens[0], tokens[-1]]), value([tokens[-1], tokens[0]])]
    return out


def _gaps_fit(v: _Value, gaps: dict[int, int]) -> bool:
    if v.apart and not gaps:
        return False
    if any(g > _GAP for g in gaps.values()):
        return False
    # "K i m": every letter apart
    return gaps.keys() <= v.breaks or len(gaps) == len(v.whole) - 1 and len(v.whole) >= 3


def _stands_alone(v: _Value, folded: str, a: int, b: int, before: str, after: str, gaps: bool) -> bool:
    """Whether the hit is a word of its own, and not a part of a longer one."""
    first, last = _script(v.whole[0]), _script(v.whole[-1])
    if first == "han" and last == "han":
        return True
    if first == "hangul" and last == "hangul":
        if len(v.whole) > 2 and not gaps:
            return True                     # "실종자김민수씨가"
        return _script(before) != "hangul" and (
            _script(after) != "hangul" or _AFTER_NAME.match(folded, b) is not None)
    if v.joined:
        return True
    if len(v.whole) < 4 or first == "digit" or last == "digit":
        digit_ok = False
    else:
        digit_ok = True                     # "johndoe1990"
    bad = {"letter"} if digit_ok else {"letter", "digit"}
    return _script(before) not in bad and _script(after) not in bad
