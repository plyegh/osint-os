"""Clues in extracted text (documents, OCR): entities, ``Label: value`` lines and dates.

Pure functions over **untrusted** text: input is capped, every regex is linear (bounded
repeats, no nested quantifiers) and every hit still goes through the ``Entity`` constructor.

A wrong hit costs the analyst more than a missed one, so the loose patterns are narrowed:
* IP addresses: no loopback/multicast, no version numbers, no numbered headings; IPv6 in 2000::/3 only;
* bare domains: listed top-level domains only; those that are also English words or file extensions
  (``.in``, ``.me``, ``.so``) need ``www.`` or a third label;
* positions: a decimal pair with a comma and at least 4 decimals each, not inside a longer list of
  numbers, or degrees with N/S and E/W;
* Bitcoin and Ethereum addresses: the checksum must hold (an all-lower-case 0x address has none);
* dates: only days that exist, as written, never with a guessed year; no version numbers;
* Korean national phone numbers: written with separators, or in a text that contains Hangul;
  returned in the form +82….
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
from collections.abc import Iterator

from ...core.entities import Entity, Relation
from ._common import clip, dedupe, mk, rel
from ._secrets import name_and_password

TYPES = frozenset({"email", "url", "phone", "username", "ip", "domain", "geo", "crypto_address"})
MAX_SCAN = 1_000_000
MAX_PER_TYPE = 50
MAX_FIELDS = 40
MAX_DATES = 50
MAX_TRIES = 500         # candidates per type that get an expensive check

_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,6}")
_URL = re.compile(r"\bhttps?://[^\s<>\"'\\^`{|}]{3,2000}", re.IGNORECASE)
_NEXT_WORDS = re.compile(r"(?<=[A-Za-z0-9])[가-힣ㄱ-ㆎ]")
_PHONE = re.compile(r"(?<![\w+])\+\d[\d ()-]{6,20}\d(?!\w)")
_HANDLE = re.compile(r"(?<![\w@./])@([A-Za-z0-9_](?:[A-Za-z0-9_.]{1,28})[A-Za-z0-9_])(?![\w@])")
# A space after the colon, or Hangul before it (성명:한가람), or a full-width colon outside of a time.
_FIELD = re.compile(r"^[ \t]{0,40}([^\W\d_][^:：\n]{1,39})(?:[:：][ \t\u3000]{1,40}"
                    r"|(?<=[가-힣)]):(?!//)|(?<!\d)：)(\S[^\n]{0,299})$", re.MULTILINE)
_SPACED_LABEL = re.compile(r"[가-힣](?: [가-힣])+")      # 성 명
_IPV4 = re.compile(r"(?<![\w.:-])(\d{1,3}(?:\.\d{1,3}){3})(?![A-Za-z0-9_-]|\.\d|/\d)")
_VERSION = re.compile(r"(?:\bv|version|release|build|firmware|\bver\.?|버전)[ :.]{0,3}$", re.IGNORECASE)
_IPV6 = re.compile(r"(?<![\w:.])([23][0-9A-Fa-f]{3}:[0-9A-Fa-f:]{2,34})(?![A-Za-z0-9_:/])")
_DOMAIN = re.compile(r"(?<![\w@/.=%&#\\-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,5}"
                     r"[A-Za-z]{2,12})(?![A-Za-z0-9_@(-]|\.\w)")
_TLDS = frozenset((
    "com net org edu gov mil int info biz name mobi asia jobs museum travel aero coop "
    "app dev xyz online site shop store club blog tech cloud wiki news live link agency "
    "kr jp cn tw hk sg vn th ph id my in au nz uk ie fr de nl be lu ch at it es pt gr tr ru ua by kz pl cz "
    "sk hu ro bg rs hr si ee lv lt fi se no dk is eu us ca mx br ar cl co pe ve za eg ma ng ke il ir iq sa "
    "ae qa pk bd lk np io ai me tv cc gg to so ly fm im la ws").split())
#: also a word, a file extension or a frequent typo after a full stop
_RISKY_TLDS = frozenset((
    "in it is at be by no so to me us my id im as la link live name news site store shop cloud club blog "
    "wiki app int travel ps ai cc co ee es se si pe de ma il ar").split())
_GEO = re.compile(r"(?<![\w.,-])(-?\d{1,2}\.\d{4,15})\s{0,3},\s{0,3}(-?\d{1,3}\.\d{4,15})"
                  r"(?![A-Za-z0-9_.]|\s{0,3},\s{0,3}-?\d)")
_LIST_BEFORE = re.compile(r"\d\s{0,3},\s{0,3}$")
_ANGLE = (r"(\d{1,3}(?:\.\d{1,10})?)\s?°\s?(?:(\d{1,2}(?:\.\d{1,10})?)\s?['′’]\s?"
          r"(?:(\d{1,2}(?:\.\d{1,10})?)\s?(?:[\"″”]|'')\s?)?)?")
_DMS = re.compile(rf"(?<![\w.]){_ANGLE}([NS])[\s,/]{{0,4}}{_ANGLE}([EW])(?![A-Za-z0-9_])")
_BTC = re.compile(r"(?<!\w)([13][1-9A-HJ-NP-Za-km-z]{25,34}|bc1[02-9ac-hj-np-z]{11,87})(?![A-Za-z0-9_])")
_ETH = re.compile(r"(?<!\w)(0x[0-9a-fA-F]{40})(?![A-Za-z0-9_])")
_KR_MOBILE = re.compile(r"(?<![\w+.-])01([016789])([ .-]?)([1-9]\d{2,3})([ .-]?)(\d{4})"
                        r"(?![A-Za-z0-9_-]|\.\d)")
_KR_LAND = re.compile(r"(?<![\w+.-])\(?0(2|3[1-3]|4[1-4]|5[1-5]|6[1-4]|70|80)(?:\) ?|-)([2-9]\d{2,3})-(\d{4})"
                      r"(?![A-Za-z0-9_-]|\.\d)")
_HANGUL = re.compile(r"[가-힣]")
_MONTHS = (r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?|"
           r"Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)")
_DATE = re.compile(
    r"(?<![A-Za-z0-9_/.,-])(?:"
    r"(?P<d1>\d{1,2})(?P<s1>[/.-])(?P<m1>\d{1,2})(?P=s1)(?P<y1>\d{4})"
    r"|(?P<y2>\d{4})(?:(?P<s2>[/.-])(?P<m2>\d{1,2})(?P=s2)|\. (?P<m3>\d{1,2})\. )(?P<d2>\d{1,2})"
    r"|(?:(?P<y4>\d{4}|\d{2}) ?년 {0,2})?(?P<m4>\d{1,2}) ?월 {0,2}(?P<d4>\d{1,2}) ?일(?![간차])"
    rf"|\d{{1,2}}(?:st|nd|rd|th)? {_MONTHS} \d{{4}}|{_MONTHS} \d{{1,2}},? \d{{4}})(?![\d/-]|\.\d|,\d)",
    re.IGNORECASE)


def _is_day(m: re.Match[str]) -> bool:
    """Whether the numbers can be a day at all; a date without a year may also be 29 February."""
    g = m.groupdict()
    month, day = g["m1"] or g["m2"] or g["m3"] or g["m4"], g["d1"] or g["d2"] or g["d4"]
    if not month:                                   # written with the name of the month
        return True
    year = g["y1"] or g["y2"] or g["y4"] or ""
    if len(year) == 4 and not 1800 <= int(year) <= 2100:
        return False
    y, a, b = int(year) if len(year) == 4 else 2000, int(month), int(day)
    for mm, dd in ((a, b), (b, a)) if g["y1"] else ((a, b),):       # 12/31/2006 and 31/12/2006
        try:
            dt.date(y, mm, dd)
        except ValueError:
            continue
        return True
    return False


def fields(text: str) -> dict[str, str]:
    """``Label: value`` lines (case files, forms, letters). First value of a label wins."""
    out: dict[str, str] = {}
    for m in _FIELD.finditer(text[:MAX_SCAN]):
        label = " ".join(m.group(1).split())
        if _SPACED_LABEL.fullmatch(label):
            label = label.replace(" ", "")
        if len(label.split()) > 5 or "//" in label:     # a sentence, not a label
            continue
        out.setdefault(clip(label, 40), clip(m.group(2).strip(), 300))
        if len(out) >= MAX_FIELDS:
            break
    return out


def dates(text: str) -> list[str]:
    """Dates as they are written: a missing year stays missing."""
    text = text[:MAX_SCAN]
    return dedupe(m[0] for m in _DATE.finditer(text)
                  if _is_day(m) and not _VERSION.search(text[max(0, m.start() - 20):m.start()]))[:MAX_DATES]


def _trim_url(url: str) -> str:
    """Drop the punctuation around a URL, also ``)`` followed by a Korean particle."""
    # "https://b.example/abc확인해": letters right behind an ASCII one are the next word of the text, those
    # behind a separator ("/wiki/서울") belong to the address
    host = url.find("/", url.find("//") + 2)
    if host > 0 and (m := _NEXT_WORDS.search(url, host)):
        url = url[:m.start()]
    if "(" not in url:
        url = url.partition(")")[0]
    url = url.rstrip(".,;:!?]")
    odd = url.count(")") - url.count("(")
    while odd > 0 and url.endswith(")"):
        url, odd = url[:-1].rstrip(".,;:!?]"), odd - 1
    return url


def emails(text: str) -> Iterator[str]:
    """Not the password in ``https://kim:password@example.org`` or ``kim:password@example.org``."""
    for m in _EMAIL.finditer(text):
        before = text[max(0, m.start() - 200):m.start()]
        site = before.rpartition("://")
        if site[1] and not re.search(r"[\s/?#]", site[2]) or before[-1:] == ":" and name_and_password(
                before.split()[-1] + m[0]):
            continue
        yield m[0].rstrip(".-")


def _ips(text: str) -> Iterator[str]:
    for m in _IPV4.finditer(text):
        octets = m[1].split(".")
        if any(int(o) > 255 or (len(o) > 1 and o[0] == "0") for o in octets):
            continue
        ip = ipaddress.ip_address(m[1])
        if octets[0] == "0" or ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            continue
        before = text[max(0, m.start() - 20):m.start()]
        if _VERSION.search(before):
            continue
        heading = not before.rpartition("\n")[2].strip() and text[m.end():m.end() + 1] in (" ", "\t")
        if heading and all(int(o) < 30 for o in octets):    # "3.2.1.4 Scope of work"
            continue
        yield m[1]
    for m in _IPV6.finditer(text):
        try:
            yield str(ipaddress.IPv6Address(m[1].rstrip(":") if not m[1].endswith("::") else m[1]))
        except ValueError:
            continue


def _domains(text: str) -> Iterator[str]:
    for m in _DOMAIN.finditer(text):
        labels = m[1].split(".")
        tld = labels[-1]
        if tld.lower() not in _TLDS or not (tld.islower() or m[1].isupper()):
            continue
        if len(labels) == 2 and (tld.lower() in _RISKY_TLDS or len(labels[0]) < 2):
            continue
        yield m[1].lower()


def _positions(text: str) -> Iterator[str]:
    for m in _GEO.finditer(text):
        if not _LIST_BEFORE.search(text[max(0, m.start() - 8):m.start()]):
            yield f"{m[1]},{m[2]}"
    for m in _DMS.finditer(text):
        lat, lon = (sum(float(x or 0) / d for x, d in zip(g, (1, 60, 3600), strict=True))
                    for g in (m.group(1, 2, 3), m.group(5, 6, 7)))
        yield f"{-lat if m[4] == 'S' else lat:.6f},{-lon if m[8] == 'W' else lon:.6f}"


def _wallets(text: str) -> Iterator[str]:
    try:
        from ..person.crypto import classify  # late: a broken person package must not stop media
    except ImportError:
        return
    for rx in (_BTC, _ETH):
        for v in dedupe(m[1] for m in rx.finditer(text))[:MAX_TRIES]:
            if classify(v).get("valid"):
                yield v


def _korean_phones(text: str) -> Iterator[str]:
    hangul = bool(_HANGUL.search(text))
    for m in _KR_MOBILE.finditer(text):
        if m[2] == m[4] and (m[2] or hangul):
            yield f"+821{m[1]}{m[3]}{m[5]}"
    if hangul:
        for m in _KR_LAND.finditer(text):
            yield f"+82{m[1]}{m[2]}{m[3]}"


def candidates(text: str) -> Iterator[tuple[str, str]]:
    text = text[:MAX_SCAN]
    yield from (("email", e) for e in dedupe(emails(text))[:MAX_PER_TYPE])
    urls = dedupe(_trim_url(m.group(0)) for m in _URL.finditer(text))[:MAX_PER_TYPE]
    yield from (("url", u) for u in urls)
    plus = [m.group(0) for m in _PHONE.finditer(text)]
    yield from (("phone", p) for p in dedupe(plus + list(_korean_phones(text)))[:MAX_PER_TYPE])
    yield from (("username", h) for h in dedupe(m.group(1) for m in _HANDLE.finditer(text))[:MAX_PER_TYPE])
    text = _URL.sub(" ", _EMAIL.sub(" ", text))     # their hosts are part of the hits above
    for type_, hits in (("ip", _ips(text)), ("domain", _domains(text)), ("geo", _positions(text)),
                        ("crypto_address", _wallets(text))):
        yield from ((type_, v) for v in dedupe(hits)[:MAX_PER_TYPE])


def findings(source: Entity, text: str, module: str, evidence: str) -> Iterator[Entity | Relation]:
    """Entities found in ``text``, each linked to ``source`` with a ``mentions`` relation."""
    for type_, value in candidates(text):
        e = mk(type_, value, module, evidence=evidence)
        if e is not None and e.id != source.id:
            yield e
            yield rel(source, e, "mentions", module, found_in=source.value)
