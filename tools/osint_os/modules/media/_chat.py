"""Reads chat exports for media.chat_export: Telegram (JSON), WhatsApp and KakaoTalk (text), a mailbox (mbox).

Runs in a child process with limits on memory and time (``worker``), because the file is untrusted and
large. It is read as a stream: only the lists of participants, links and dates grow with the file, and these
have a limit. No regex can take more than linear time.

What each format looks like was read here:
* Telegram Desktop: ``Telegram/SourceFiles/export/output/export_output_json.cpp`` in
  https://github.com/telegramdesktop/tdesktop. One chat is an object with ``name type id messages``; an
  account has such objects in ``chats.list`` and ``left_chats.list``. ``date_unixtime`` is UTC, ``date`` the
  clock of the computer that made the export.
* mbox: RFC 4155 and what mail programs write. ``From `` at the start of a line, after an empty line, begins a
  message; in a text it is written ``>From ``.
* WhatsApp documents its format nowhere. The two forms are ``12/31/23, 9:15 PM - Name: text`` (Android) and
  ``[31.12.23, 21:15:03] Name: text`` (iPhone), with the date as the phone writes it.
* KakaoTalk documents its format nowhere either. The file begins with a title (``... 카카오톡 대화``,
  ``KakaoTalk Chats with ...``). On a computer a line with the date stands before the messages of a day
  (``[Name] [오후 9:15] text``), on a phone the whole date is in each line
  (``2023년 12월 31일 오후 9:15, Name : text``).

**WhatsApp dates.** Each order of day, month and year is tried on every date of the file. Exactly one must be
left, and it must not make the messages jump back in time more often than another; else there are no dates.
Whoever wrote in a chat can have pasted lines that look like messages: they are counted as such.
"""

from __future__ import annotations

import binascii
import codecs
import datetime as dt
import io
import json
import os
import quopri
import re
import resource
import stat
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterator
from email.errors import MessageError
from email.header import decode_header
from email.utils import getaddresses, parsedate_to_datetime
from functools import lru_cache
from typing import Any, BinaryIO, TextIO

from ...core.detect import INVISIBLE, mask_sensitive
from ...core.entities import InvalidEntity, normalize
from . import _textscan as ts
from ._secret_runs import public_part
from ._secrets import secret_kind

MAX_BYTES = 200 * 1024**2
MAX_MESSAGES = 1_000_000
MAX_PEOPLE = 1000
MAX_ITEMS = 2000
SOFT_TIME = 45.0            # then the reader stops and says what it has; the parent kills it at 60
MEMORY = 1024**3
MAX_KEYS = 100_000          # different links or people counted at a time
MAX_KEY_CHARS = 16_000_000
MAX_LINE = 1 << 16
MAX_VALUE = 1 << 22         # characters of one JSON message
MAX_PART = 1 << 20          # of the text in one part of a mail
MAX_HEAD = 1 << 18
MAX_HEADER = 1 << 16        # of one header
BATCH = 1 << 19             # characters of text looked through at once
CHUNK = 1 << 20
_NOT_ASCII = re.compile(r"[^!-~]")
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


class Stop(Exception):
    """Enough read: ``seconds`` or ``messages``."""


class Damaged(Exception):
    pass


class NotThis(Exception):
    """The file is no export of this kind."""


def encodable(s: str) -> str:
    """Without halves of characters (``"\\ud800"`` in JSON), which no database takes."""
    try:
        s.encode()
    except UnicodeEncodeError:
        return s.encode("utf-8", "replace").decode()
    return s


class Tally:
    """How often each key came. When there are too many, the rarest half is forgotten."""

    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()
        self.chars = self.forgotten = 0

    def add(self, key: str, n: int = 1) -> None:
        if key not in self.counts:
            if len(self.counts) >= MAX_KEYS or self.chars >= MAX_KEY_CHARS:
                self._prune()
            self.chars += len(key)
        self.counts[key] += n

    def _prune(self) -> None:
        kept = self.counts.most_common(len(self.counts) // 2)
        self.forgotten += len(self.counts) - len(kept)
        self.counts = Counter(dict(kept))
        self.chars = sum(map(len, self.counts))


class Collector:
    """Everything that is kept of an export while it is read."""

    def __init__(self, stop_at: float) -> None:
        self.stop_at = stop_at
        self.messages = self.service = self.unreadable = self.chats = 0
        self.long = 0                   # messages of which only the beginning was read
        self.people = Tally()           # messages written
        self.received = Counter[str]()
        self.names: dict[str, str] = {}
        self.found = {t: Tally() for t in ("url", "email", "phone", "crypto_address")}
        self.first: float | None = None
        self.last: float | None = None
        self.zone = "utc"
        self.name = ""
        self._texts: list[str] = []
        self._size = 0
        self._latest = time.time() + 86400

    def check(self) -> None:
        if time.monotonic() > self.stop_at:
            raise Stop("seconds")

    def message(self) -> None:
        if self.messages + self.service >= MAX_MESSAGES:
            raise Stop("messages")
        self.messages += 1

    def person(self, key: str, name: str = "", wrote: int = 1) -> None:
        self.people.add(key, wrote)
        if not wrote:
            self.received[key] += 1
        if name and key not in self.names:
            self.names[key] = name[:200]
        if len(self.names) > 2 * MAX_KEYS or len(self.received) > 2 * MAX_KEYS:
            known = self.people.counts
            self.names = {k: v for k, v in self.names.items() if k in known}
            self.received = Counter({k: v for k, v in self.received.items() if k in known})

    def moment(self, seconds: float) -> None:
        if 0 < seconds <= self._latest:
            self.first = seconds if self.first is None else min(self.first, seconds)
            self.last = seconds if self.last is None else max(self.last, seconds)

    def text(self, s: str) -> None:
        self._texts.append(s)
        self._size += len(s) + 1
        if self._size >= BATCH:
            self.look()

    def look(self) -> None:
        """Links, addresses and numbers in the texts so far. Nothing else of them is kept."""
        text = encodable("\n".join(self._texts))
        self._texts, self._size = [], 0
        for start in range(0, len(text), 4 * BATCH):
            self._scan(text[start:start + 4 * BATCH])
            self.check()

    def _scan(self, text: str) -> None:
        if "@" in text:
            for address in ts.emails(text):
                self.found["email"].add(address.lower())
        for m in ts._URL.finditer(text):
            # People write on right behind a link ("...me/abc비밀번호는"). Copied links are ASCII
            # (%ED%95...), so the rest is text of the message. A link with such letters in it is cut, one with
            # them in its host is lost.
            if len(link := ts._trim_url(_NOT_ASCII.split(m[0], maxsplit=1)[0])) > len("https://"):
                self.found["url"].add(link)
        for m in ts._PHONE.finditer(text):
            self.found["phone"].add(re.sub(r"[^\d+]", "", m[0]))
        for number in ts._korean_phones(text):
            self.found["phone"].add(number)
        for rx in (ts._BTC, ts._ETH):
            for m in rx.finditer(text):
                self.found["crypto_address"].add(m[1])


# ---------------------------------------------------------------- Telegram
_SPACE = re.compile(r"[ \t\r\n]*")
_TOKEN = re.compile(r'["{}\[\]]')
_IN_STRING = re.compile(r'["\\]')
_SCALAR = re.compile(r"[^,\]}\s]*")
_CHAT_TYPES = frozenset("saved_messages replies verification_codes personal_chat bot_chat private_group "
                        "private_supergroup public_supergroup private_channel public_channel".split())
_PEER = re.compile(r"(?:user|channel|chat)[0-9]{1,20}")


class Json:
    """Walks through a JSON file without loading it. ``value`` reads one small value, ``skip`` passes over
    one of any size and depth."""

    def __init__(self, fh: BinaryIO, encoding: str, check: Any) -> None:
        self._fh, self._check = fh, check
        self._decode = codecs.getincrementaldecoder(encoding)("replace").decode
        self._read = json.JSONDecoder(parse_constant=lambda _: None).raw_decode
        self.buf, self.pos, self.eof = "", 0, False
        self._failed = 0

    def _fill(self) -> None:
        self._check()
        data = self._fh.read(CHUNK)
        self.eof = not data
        self.buf, self.pos = self.buf[self.pos:] + self._decode(data, not data), 0

    def peek(self) -> str:
        """The next character that is not a space, "" at the end."""
        while True:
            self.pos = _SPACE.match(self.buf, self.pos).end()       # type: ignore[union-attr]
            if self.pos < len(self.buf):
                return self.buf[self.pos]
            if self.eof:
                return ""
            self._fill()

    def expect(self, c: str) -> None:
        if self.peek() != c:
            raise Damaged
        self.pos += 1

    def value(self, limit: int = MAX_VALUE) -> tuple[Any, bool]:
        """(value, it could be read). One that is too long or too deep, or no JSON, is passed over."""
        self.peek()
        if self._failed < 1000:         # a failure takes as long as the buffer is, and each chunk brings one
            try:
                got, end = self._read(self.buf, self.pos)
                if end < len(self.buf):                         # else "12" can go on in the next chunk
                    self.pos = end
                    return got, True
            except (ValueError, RecursionError):
                self._failed += 1
        text = self.skip(limit)
        try:
            return (None, False) if text is None else (self._read(text)[0], True)
        except (ValueError, RecursionError):
            return None, False

    def skip(self, keep: int = 0) -> str | None:
        """Passes over one value and returns its text when it is not longer than ``keep``."""
        first = self.peek()
        if first in ("", ",", "]", "}", ":"):
            raise Damaged
        parts: list[str] = []
        size = depth = 0
        inside = False
        while True:
            start, end = self.pos, -1
            if first not in ('"', "{", "["):
                at = _SCALAR.match(self.buf, start).end()       # type: ignore[union-attr]
                end = at if at < len(self.buf) or self.eof else -1
            else:
                at = start
                while m := (_IN_STRING if inside else _TOKEN).search(self.buf, at):
                    at = m.end()
                    if m[0] == "\\":
                        if at == len(self.buf):
                            at -= 1
                            break
                        at += 1
                    elif m[0] == '"':
                        inside = not inside
                    else:
                        depth += 1 if m[0] in "{[" else -1
                    if depth <= 0 and not inside:
                        end = at
                        break
                else:
                    at = len(self.buf)
            size += at - start
            if size <= keep:
                parts.append(self.buf[start:at])
            self.pos = at
            if end >= 0:
                return "".join(parts) if size <= keep else None
            if self.eof:
                raise Damaged
            self._fill()

    def items(self) -> Iterator[None]:
        """Stands before each entry of a list; the caller reads or skips it."""
        self.expect("[")
        if self.peek() == "]":
            self.pos += 1
            return
        while True:
            yield
            c = self.peek()
            self.pos += 1
            if c == "]":
                return
            if c != ",":
                raise Damaged

    def keys(self) -> Iterator[str]:
        self.expect("{")
        if self.peek() == "}":
            self.pos += 1
            return
        while True:
            if self.peek() != '"':
                raise Damaged
            key, _ = self.value(1000)
            self.expect(":")
            yield key if isinstance(key, str) else ""
            c = self.peek()
            self.pos += 1
            if c == "}":
                return
            if c != ",":
                raise Damaged


def _iso(text: Any) -> float | None:
    """``2023-12-31T21:15:03``: the clock of the computer, read as if it were UTC."""
    if not isinstance(text, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", text, re.ASCII):
        return None
    try:
        return dt.datetime.fromisoformat(text + "+00:00").timestamp()
    except ValueError:
        return None


def _telegram_text(text: Any) -> str:
    """The text of a message and the links behind its words."""
    if isinstance(text, str):
        return text
    out = []
    for part in text if isinstance(text, list) else ():
        if isinstance(part, str):
            out.append(part)
        elif isinstance(part, dict):
            out += [x for x in (part.get("text"), "\n", part.get("href"), "\n") if isinstance(x, str)] \
                if part.get("href") else [part["text"]] if isinstance(part.get("text"), str) else []
    return "".join(out)


def _telegram_message(c: Collector, m: dict[str, Any]) -> bool:
    kind = m.get("type")
    if kind not in ("message", "service", "unsupported") or "id" not in m:
        return False
    c.message()
    if kind == "service":
        c.messages, c.service = c.messages - 1, c.service + 1
    role = "from" if kind == "message" else "actor"
    name, who = m.get(role), m.get(f"{role}_id")
    name = name if isinstance(name, str) else ""
    if type(who) is int:                # exports of 2020 and before
        who = f"user{who}"
    if isinstance(who, str) and _PEER.fullmatch(who):
        c.person(f"account\0telegram:{who}", name, int(kind == "message"))
    elif name:
        c.person(f"person\0{name[:200]}", "", int(kind == "message"))
    when = m.get("date_unixtime")
    if isinstance(when, str) and re.fullmatch(r"[0-9]{1,11}", when):
        c.moment(int(when))
    elif (local := _iso(m.get("date"))) is not None:
        c.zone = "local"
        c.moment(local)
    if text := _telegram_text(m.get("text")):
        c.text(text)
    if isinstance(contact := m.get("contact_information"), dict) and isinstance(
            number := contact.get("phone_number"), str) and number.strip():
        c.text("+" + number.strip().lstrip("+0"))
    return True


def telegram(fh: BinaryIO, encoding: str, c: Collector) -> None:
    j = Json(fh, encoding, c.check)
    known = False

    def chat(key: str, about: dict[str, Any]) -> None:
        """One key of the object of a chat."""
        nonlocal known
        if key == "messages" and j.peek() == "[":
            known = known or about.get("type") in _CHAT_TYPES and "id" in about
            c.chats += 1
            for _ in j.items():
                m, _ok = j.value()
                if isinstance(m, dict) and _telegram_message(c, m):
                    known = True
                elif not known:
                    raise NotThis
                else:
                    c.unreadable += 1
        elif key in ("name", "type", "id"):
            about[key] = j.value(10_000)[0]
            if key == "name" and isinstance(about[key], str):
                c.name = about[key]
        else:
            j.skip()

    try:
        top: dict[str, Any] = {}
        for key in j.keys():
            if key in ("chats", "left_chats") and j.peek() == "{":
                for inner in j.keys():
                    if inner != "list" or j.peek() != "[":
                        j.skip()
                        continue
                    for _ in j.items():
                        if j.peek() != "{":
                            j.skip()
                            continue
                        about: dict[str, Any] = {}
                        for k in j.keys():
                            chat(k, about)
            else:
                chat(key, top)
        if j.peek():                    # something behind the end
            raise Damaged
    except Damaged:
        if not known:
            raise NotThis from None
        raise
    if not known:
        raise NotThis


# ---------------------------------------------------------------- WhatsApp
_MARKS = INVISIBLE | dict.fromkeys((0xA0, 0x2007, 0x2009, 0x202F), " ")
_HALF = r"[AaPp]\.? ?[Mm]\.?|오전|오후|午前|午後|上午|下午"
_WA = re.compile(
    r"(\[)?(\d{1,4})([./-]) ?(\d{1,2})\3 ?(\d{1,4})\.?(,)?(?: à| às| um)? (?:(" + _HALF + r") ?)?"
    r"(\d{1,2})[:.](\d{2})(?:[:.](\d{2}))?(?: ?(" + _HALF + r"))?(?(1)\] ?| - )(.*)", re.DOTALL)
_WA_PHONE = re.compile(r"\+\d[\d ()-]{6,20}\d")
_ORDERS = {"dmy": (2, 1, 0), "mdy": (2, 0, 1), "ymd": (0, 1, 2)}     # where year, month and day stand
_EVENING = frozenset("pP후後下")
Triple = tuple[int, int, int, bool, bool]       # the numbers of a date; four digits in the first, in the last


def _day(t: Triple, order: str) -> dt.date | None:
    """The day, or None when the numbers cannot be a day of WhatsApp (2009 to tomorrow) in this order."""
    if (order == "ymd") != t[3] and (t[3] or t[4]):
        return None
    y, m, d = (t[i] for i in _ORDERS[order])
    try:
        day = dt.date(y if y > 99 else 2000 + y, m, d)
    except ValueError:
        return None
    return day if dt.date(2009, 1, 1) <= day <= dt.date.today() + dt.timedelta(days=1) else None


def date_order(days: list[Triple]) -> str | None:
    """The only order in which every date can be; None when there is none, or more than one."""
    different = set(days)
    left = [o for o in _ORDERS if different and all(_day(t, o) for t in different)]
    if len(left) != 1:
        return None

    def back(order: str) -> int:
        """How often a message is older than the one before."""
        seen = [d for t in days if (d := _day(t, order))]
        return sum(b < a for a, b in zip(seen, seen[1:], strict=False))

    # a pasted line can bring the date that seems to prove an order
    return left[0] if all(back(left[0]) <= back(o) for o in _ORDERS) or days[0][3] else None


def whatsapp(lines: TextIO, c: Collector) -> None:
    style = None
    days: list[Triple] = []                     # each time the date changes
    clock: dict[Triple, list[int]] = {}         # date -> earliest and latest minute
    notice = ""                                 # "sender" of the first line on an iPhone: the chat itself
    wrote: set[str] = set()
    c.zone, c.chats = "local", 1
    whole = True                                # the line before had an end
    n = 0
    while line := lines.readline(MAX_LINE):
        n += 1
        if not n & 0xFFF:
            c.check()
        starts, whole = whole, line.endswith("\n")
        m = None
        if starts and (line[0].isdecimal() or line[0] == "[" or ord(line[0]) in INVISIBLE):
            m = _WA.fullmatch(line.translate(_MARKS).rstrip("\r\n"))
        if m is not None:
            bracket, a, sep, b, y, comma, half1, hour, minute, _, half2, rest = m.groups()
            h, half = int(hour), half1 or half2
            # "2023-12-31 21:15 - " is the line of a log file
            if h > (12 if half else 23) or int(minute) > 59 or not comma and not half and len(a) == 4 \
                    or max(len(a), len(y)) == 3 or style not in (None, (bracket, sep)):
                m = None
        if m is None:
            if style is None:
                if line.translate(_MARKS).strip():
                    raise NotThis
            else:
                c.text(line)
            continue
        first, style = style is None, (bracket, sep)
        c.message()
        if half:
            h = h % 12 + (12 if set(half) & _EVENING else 0)
        t = (int(a), int(b), int(y), len(a) == 4, len(y) == 4)
        if t not in clock:
            if len(clock) >= 20_000:            # 17 years have 6,000 days
                raise NotThis
            clock[t] = [1440, 0]
        if (not days or days[-1] != t) and len(days) < 100_000:
            days.append(t)
        at = h * 60 + int(minute)
        clock[t] = [min(clock[t][0], at), max(clock[t][1], at)]
        sender, colon, text = f"{rest} ".partition(": ")
        sender = sender.strip().removeprefix("~").strip()
        if not colon or not sender or len(sender) > 100 or re.search("[\"“”„«]", sender):
            c.messages, c.service = c.messages - 1, c.service + 1       # "Kim added you"
            c.text(rest)
            continue
        phone = _WA_PHONE.fullmatch(sender)
        key = f"phone\0{re.sub(r'[^0-9+]', '', sender)}" if phone else f"person\0{sender}"
        if first and ": \u200e" in line[:300]:
            notice = key
            c.messages, c.service = c.messages - 1, c.service + 1
            continue
        if key == notice and key not in wrote:
            if ": \u200e" in line[:300]:        # more of the app's own notices
                c.messages, c.service = c.messages - 1, c.service + 1
                continue
            wrote.add(key)
        c.person(key)
        c.text(text)
    if style is None:
        raise NotThis
    if order := date_order(days):
        for t, (low, high) in clock.items():
            if day := _day(t, order):
                midnight = dt.datetime(day.year, day.month, day.day, tzinfo=dt.UTC).timestamp()
                c.moment(midnight + low * 60)
                c.moment(midnight + high * 60)
    else:
        c.zone = "unknown"


# ---------------------------------------------------------------- KakaoTalk
_KT_TITLE = re.compile(r".{0,300}카카오톡 ?대화|KakaoTalk Chats? with .{0,300}")
_KT_CLOCK = r"(?:(오전|오후) ?)?(\d{1,2}):(\d{2})(?: ?([AP]M))?"
_KT_PC = re.compile(rf"\[([^\n]{{1,100}}?)\] \[{_KT_CLOCK}\] (.*)", re.DOTALL)
_KT_PHONE = re.compile(r"(\d{4})(?:년|\.) (\d{1,2})(?:월|\.) (\d{1,2})(?:일|\.) "
                       rf"{_KT_CLOCK}(?:, (.*))?", re.DOTALL)
_KT_DAY = re.compile(r"(?:-{5,30} )?(?:(\d{4})년 (\d{1,2})월 (\d{1,2})일 [월화수목금토일]요일"
                     r"|[A-Z][a-z]{5,8}, ([A-Z][a-z]{2,8}) (\d{1,2}), (\d{4}))(?: -{5,30})?")
_KT_SAVED = re.compile(r"(?:저장한 날짜|Date Saved) ?:.{0,60}")
_MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
           "November", "December")


def _kt_minute(half: str | None, hour: str, minute: str, half_en: str | None) -> int | None:
    h, m, half = int(hour), int(minute), half or half_en
    if h > (12 if half else 23) or m > 59:
        return None
    return (h % 12 + (12 if half in ("오후", "PM") else 0) if half else h) * 60 + m


def _kt_midnight(y: int, m: int, d: int) -> float | None:
    """KakaoTalk began in 2010."""
    try:
        return dt.datetime(y, m, d, tzinfo=dt.UTC).timestamp() if y >= 2010 else None
    except ValueError:
        return None


def kakaotalk(lines: TextIO, c: Collector) -> None:
    c.zone, c.chats = "local", 1
    title, known = False, False
    pc: bool | None = None                      # which of the two forms the file has
    day: float | None = None
    whole = True
    n = 0
    while line := lines.readline(MAX_LINE):
        n += 1
        if not n & 0xFFF:
            c.check()
        starts, whole = whole, line.endswith("\n")
        plain = line.translate(_MARKS).rstrip("\r\n") if starts else ""
        if not title:
            if plain.strip():
                if not _KT_TITLE.fullmatch(plain.strip()):
                    raise NotThis
                title = True
            continue
        if starts and pc is not False and (m := _KT_DAY.fullmatch(plain.strip())):
            if m[1]:
                day = _kt_midnight(int(m[1]), int(m[2]), int(m[3]))
            elif m[4] in _MONTHS:
                day = _kt_midnight(int(m[6]), _MONTHS.index(m[4]) + 1, int(m[5]))
            known = True
            continue
        if starts and pc is not False and (m := _KT_PC.fullmatch(plain)) \
                and (at := _kt_minute(*m.group(2, 3, 4, 5))) is not None:
            pc, moment, sender, text = True, day, m[1], m[6]
        elif starts and not pc and (m := _KT_PHONE.fullmatch(plain)) \
                and (at := _kt_minute(*m.group(4, 5, 6, 7))) is not None:
            pc, moment = False, _kt_midnight(int(m[1]), int(m[2]), int(m[3]))
            if m[8] is None:                    # the line above the messages of a day
                continue
            sender, colon, text = f"{m[8]} ".partition(" : ")
            if not colon or len(sender) > 100:  # "Kim left"
                sender, text = "", m[8]
        else:
            if known and not _KT_SAVED.fullmatch(plain):
                c.text(line)
            continue
        known = True
        c.message()
        if moment is not None:
            c.moment(moment + at * 60)
        if sender.strip():
            c.person(f"person\0{sender.strip()}")
        else:
            c.messages, c.service = c.messages - 1, c.service + 1
        c.text(text)
    if not known:
        raise NotThis


# ---------------------------------------------------------------- mbox
_SEPARATOR = re.compile(rb"From (?:[^\s]{1,320} {1,5}|- )?(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),? "
                        rb"[ -~]{10,60}\r?\n?|From \r?\n")
_WANTED = frozenset((b"from", b"to", b"cc", b"date", b"content-type", b"content-transfer-encoding"))
_BOUNDARY = re.compile(r'boundary\s{0,5}=\s{0,5}(?:"([^"]{1,200})"|([^\s;"]{1,200}))', re.IGNORECASE)
_B64_WORD = re.compile(r"(=\?[^?\s]{1,60}\?[bB]\?)([^?]{0,1000})\?=")
_CHARSET = re.compile(r'charset\s{0,5}=\s{0,5}"?([\w.:-]{1,40})', re.IGNORECASE)
_MIME = re.compile(r"\s{0,20}([\w.+-]{1,80}/[\w.+-]{1,120})")
_ADDRESS = re.compile(r"[^\s@<>\",;:()\[\]\\]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,6}")


def _whole(data: str) -> str:
    """Base64 without what cannot be decoded; the last character of a text that is cut off can be one."""
    raw = re.sub("[^A-Za-z0-9+/]", "", data)
    raw = raw[:-1] if len(raw) % 4 == 1 else raw
    return raw + "=" * (-len(raw) % 4)


def _words(value: str) -> str:
    """RFC 2047: ``=?utf-8?B?...?=``."""
    if "=?" not in value:
        return value
    value = _B64_WORD.sub(lambda m: f"{m[1]}{_whole(m[2])}?=", value)
    out = []
    try:
        for raw, charset in decode_header(value):
            out.append(raw if isinstance(raw, str) else raw.decode(charset or "latin-1", "replace"))
    except (LookupError, ValueError, MessageError):      # HeaderParseError is no ValueError
        return ""
    return "".join(out)


def _addresses(value: str) -> tuple[tuple[str, str], ...]:
    return _few_addresses(value) if len(value) < 300 else _few_addresses.__wrapped__(value)


@lru_cache(maxsize=4096)
def _few_addresses(value: str) -> tuple[tuple[str, str], ...]:
    """(address, name) in a header. The addresses are looked for first: an encoded name can hold a comma."""
    try:
        found = getaddresses([value])
    except (ValueError, IndexError, RecursionError):
        found = []
    good = [(a.lower(), _words(n)) for n, a in found if _ADDRESS.fullmatch(a)]
    return tuple(good or [(a.lower(), "") for a in _ADDRESS.findall(value)])


def _header(lines: list[bytes]) -> tuple[dict[str, str], bool]:
    """(the headers that are needed, unfolded, the first of each name; one was too long)."""
    out: dict[str, str] = {}
    long = False
    key, parts = "", []
    for line in [*lines, b"end:"]:
        if line[:1] in (b" ", b"\t"):
            if key:
                parts.append(line)
            continue
        if key:
            whole = b"".join(parts)
            long = long or len(whole) > MAX_HEADER
            if len(whole) > MAX_HEADER:         # half an address would be a wrong one
                whole = whole[:MAX_HEADER].rpartition(b",")[0] or whole[:MAX_HEADER]
            text = whole.decode("utf-8", "replace")
            out.setdefault(key, " ".join(text.split()))
        name, colon, value = line.partition(b":")
        key = name.strip().lower().decode("ascii") if colon and name.strip().lower() in _WANTED else ""
        parts = [value]
    return out, long


class Mail:
    """One message, line by line."""

    def __init__(self, c: Collector) -> None:
        self.c = c
        self.state = "head"             # head | part head | text | skip
        self.lines: list[bytes] = []
        self.size = 0
        self.boundaries: set[bytes] = set()
        self.top = True
        self.how = ("", "", "")
        self.long = self.broken = False

    def line(self, raw: bytes, starts: bool) -> None:
        if self.state in ("head", "part head"):
            if raw in (b"\n", b"\r\n") and starts:
                self._head()
            else:
                self._keep(raw, MAX_HEAD)
            return
        if starts and raw[:2] == b"--" and self.boundaries:
            mark = raw.rstrip()[2:]
            if mark in self.boundaries or mark[-2:] == b"--" and mark[:-2] in self.boundaries:
                self.flush()
                self.state = "part head" if mark in self.boundaries else "skip"
                return
        if self.state == "text":
            self._keep(raw, MAX_PART)

    def _keep(self, raw: bytes, limit: int) -> None:
        if self.size < limit:
            self.lines.append(raw)
            self.size += len(raw)
        else:
            self.long = True

    def _head(self) -> None:
        h, long = _header(self.lines)
        self.long = self.long or long
        self.lines, self.size = [], 0
        if self.top:
            self.top = False
            self._message(h)
        kind = h.get("content-type", "")
        m = _MIME.match(kind)
        mime = m[1].lower() if m else "text/plain"
        if b := _BOUNDARY.search(kind):
            if len(self.boundaries) < 50:
                self.boundaries.add((b[1] or b[2]).encode("utf-8", "replace").rstrip())
            else:
                self.long = True
        charset = _CHARSET.search(kind)
        self.how = (mime, h.get("content-transfer-encoding", "").lower(), charset[1] if charset else "utf-8")
        self.state = "text" if mime in ("text/plain", "text/html") else \
            "part head" if mime == "message/rfc822" else "skip"

    def _message(self, h: dict[str, str]) -> None:
        self.c.message()
        for address, name in _addresses(h.get("from", "")):
            self.c.person(f"email\0{address}", name)
        for address, name in _addresses(h.get("to", "")) + _addresses(h.get("cc", "")):
            self.c.person(f"email\0{address}", name, 0)
        try:
            when = parsedate_to_datetime(h.get("date", "")[:200])
            if when.tzinfo is None:             # "-0000": UTC, the place is not told
                when = when.replace(tzinfo=dt.UTC)
            self.c.moment(when.timestamp())
        except (ValueError, TypeError, OverflowError, IndexError):
            pass

    def flush(self) -> None:
        """The end of a part."""
        lines, self.lines, self.size = self.lines, [], 0
        if self.state != "text" or not lines:
            return
        mime, encoding, charset = self.how
        data = b"".join(lines)
        if encoding == "base64":
            data = binascii.a2b_base64(_whole(data.decode("latin-1")))
        elif encoding == "quoted-printable":
            data = quopri.decodestring(data)
        try:
            text = data.decode(charset, "replace")
        except (LookupError, ValueError):
            text = data.decode("utf-8", "replace")
        if mime == "text/html":
            from .email_file import html_text
            text = html_text(text)
        self.c.text(text)

    def end(self) -> None:
        if self.state in ("head", "part head"):
            self._head()
        self.flush()
        self.c.long += self.long

    def safely(self, step: Callable[..., None], *args: Any) -> None:
        """One mail that breaks a decoder does not end the mailbox: it is counted and passed over."""
        if self.broken:
            return
        try:
            step(*args)
        except (Stop, MemoryError):
            raise
        except Exception:  # noqa: BLE001 - the decoders of the library raise many kinds
            self.broken = True
            self.c.unreadable += 1


def mbox(fh: BinaryIO, c: Collector) -> None:
    mail: Mail | None = None
    blank = whole = True
    n = 0
    c.chats = 1
    while raw := fh.readline(MAX_LINE):
        n += 1
        if not n & 0xFFF:
            c.check()
        starts, whole = whole, raw.endswith(b"\n")
        if starts and blank and raw[:5] == b"From " and _SEPARATOR.fullmatch(raw):
            if mail:
                mail.safely(mail.end)
            mail = Mail(c)
        elif mail is None:
            raise NotThis
        else:
            mail.safely(mail.line, raw, starts)
        blank = starts and raw in (b"\n", b"\r\n")
    if mail is None:
        raise NotThis
    mail.safely(mail.end)


# ---------------------------------------------------------------- the result
def clean_name(name: str) -> str:
    """Without line ends, marks that turn the text around and identity numbers; "" for what looks like a
    secret."""
    name = " ".join(_CTRL.sub(" ", encodable(name[:200]).translate(INVISIBLE)).split())[:100]
    return "" if secret_kind(name, shape=False) else mask_sensitive(name)


def _people(c: Collector) -> tuple[list[dict[str, Any]], int, int]:
    """(participants, those who wrote most first; all of them; names left out)."""
    counts = c.people.counts
    ranked = sorted(counts, key=lambda k: (-counts[k], -c.received[k], k))
    out, secret = [], 0
    for key in ranked[:MAX_PEOPLE]:
        type_, _, value = key.partition("\0")
        given = c.names.get(key, "")
        name = clean_name(given)
        if type_ == "person":
            given, value = value, clean_name(value)
        secret += bool(given.strip() and not (name or type_ == "person" and value))
        entry = {"type": type_, "value": value, "name": name, "messages": counts[key]}
        if type_ == "email" and c.received[key]:
            entry["received"] = c.received[key]
        if value:
            out.append(entry)
    return out, len(counts) + c.people.forgotten, secret


def _items(c: Collector, people: set[tuple[str, str]]) -> tuple[list[dict[str, Any]], int, int]:
    """(what occurs most often, how many more there are, how many held a secret)."""
    found: Counter[tuple[str, str]] = Counter()
    for type_, tally in c.found.items():
        for raw, n in tally.counts.items():
            try:
                # a name and password in an address must be seen below, and normalize drops them
                value = raw if type_ == "url" and "@" in raw else normalize(type_, raw)
            except InvalidEntity:
                continue
            if (type_, value) not in people:
                found[type_, value] += n
    try:
        from ..person.crypto import classify  # late: a broken person package must not stop media
    except ImportError:
        classify = None
    kept: dict[tuple[str, str], int] = {}
    secrets = looked = 0
    stop_at = time.monotonic() + 8          # a long address takes up to 0.1 s
    for (type_, value), n in sorted(found.items(), key=lambda x: (-x[1], x[0])):
        if len(kept) >= MAX_ITEMS or time.monotonic() > stop_at:
            break
        looked += 1
        if type_ == "crypto_address" and not (classify and classify(value).get("valid")):
            continue
        held = type_ == "url" and secret_kind(value) is not None
        secrets += held
        try:
            value = normalize(type_, value)
            if held:
                value = public_part(value) or ""
            value = normalize(type_, mask_sensitive(value))
        except InvalidEntity:
            continue
        kept[type_, value] = kept.get((type_, value), 0) + n
    left = len(found) - looked + sum(t.forgotten for t in c.found.values())
    return [{"type": t, "value": v, "count": n} for (t, v), n in kept.items()], left, secrets


def _encoding(head: bytes) -> str | None:
    if head.startswith((b"\xff\xfe\0\0", b"\0\0\xfe\xff")):
        return None
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    return None if b"\0" in head else "utf-8-sig"


def analyse(fh: BinaryIO, stop_at: float) -> dict[str, Any]:
    """``format`` is None when this is none of the four; ``archive`` tells that it is packed."""
    head = fh.read(4096)
    fh.seek(0)
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!", b"BZh",
                        b"\xfd7zXZ\0", b"\x28\xb5\x2f\xfd")):
        return {"format": None, "archive": True}
    # a mailbox is read as bytes: a zero byte in the first mail does not matter
    encoding = "utf-8" if head.startswith(b"From ") else _encoding(head)
    if encoding is None:
        return {"format": None}
    c = Collector(stop_at)
    start = head.decode(encoding, "replace").lstrip("\ufeff \t\r\n")
    stopped, damaged = "", False
    try:
        if start.startswith("{"):
            kind = "Telegram"
            telegram(fh, encoding, c)
        elif head.startswith(b"From "):
            kind = "mbox"
            mbox(fh, c)
        elif _KT_TITLE.fullmatch(start.translate(_MARKS).partition("\n")[0].strip()):
            kind = "KakaoTalk"
            kakaotalk(io.TextIOWrapper(fh, encoding, "replace", newline="\n"), c)
        else:
            kind = "WhatsApp"
            whatsapp(io.TextIOWrapper(fh, encoding, "replace", newline="\n"), c)
    except NotThis:
        return {"format": None}
    except Stop as e:
        stopped = str(e)
    except Damaged:
        damaged = True
    if stopped and not (c.messages or c.service or c.unreadable):       # it never said what it is
        return {"format": None}
    c.stop_at = max(c.stop_at, time.monotonic()) + 1
    try:
        c.look()
    except Stop:
        stopped = stopped or "seconds"
    people, all_people, secret_names = _people(c)
    items, left, secret_items = _items(c, {(p["type"], p["value"]) for p in people})
    period = {k: dt.datetime.fromtimestamp(v, dt.UTC).strftime("%Y-%m-%dT%H:%M")
              for k, v in (("first", c.first), ("last", c.last)) if v is not None}
    return {"format": kind, "chats": c.chats, "messages": c.messages, "service": c.service, "people": people,
            "people_total": all_people, "items": items, "items_left": left, "zone": c.zone, **period,
            "secrets": secret_names + secret_items, "unreadable": c.unreadable, "long": c.long,
            "stopped": stopped,
            "damaged": damaged, "name": clean_name(c.name) if c.chats == 1 else ""}


def worker(args: list[str]) -> None:
    """Child process: ``{"path"}`` on stdin, the result of ``analyse`` as JSON on stdout. The file is opened
    here, so that 200 MB need not go through a pipe and stay in the memory of two processes."""
    for limit, value in ((resource.RLIMIT_AS, MEMORY), (resource.RLIMIT_CPU, 65),
                         (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 0)):
        resource.setrlimit(limit, (value, value))
    stop_at = time.monotonic() + SOFT_TIME
    path = json.loads(sys.stdin.buffer.read())["path"]
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with open(fd, "rb") as fh:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
            raise SystemExit(1)
        try:
            out = analyse(fh, stop_at)
        except MemoryError:
            raise
        except Exception as e:  # noqa: BLE001 - untrusted file: the reason goes to the user, the process ends
            out = {"error": type(e).__name__}
        json.dump(out, sys.stdout)
