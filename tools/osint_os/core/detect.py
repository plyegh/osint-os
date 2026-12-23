"""Input type detection: returns ranked candidates ``[{"type", "value"}, ...]``, best first.

A candidate may carry ``"sensitive"``: the text contains an identity or payment number. Such input
is never run on its own; the investigator has to choose a type (``core/case.py resolve_input``).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import re
import unicodedata

from ._tlds import TLDS
from .entities import InvalidEntity, normalize

_MAX_INPUT = 4096
_INVISIBLE = dict.fromkeys([0x200B, 0x200E, 0x200F, 0xFEFF, *range(0x202A, 0x202F), *range(0x2066, 0x206A)])
_RESERVED_TLDS = frozenset({"test", "example", "invalid", "onion", "local", "internal"})
FILE_EXTENSIONS = frozenset("""
jpg jpeg png gif webp tif tiff bmp heic heif avif svg ico psd raw cr2 nef dng mp4 mkv avi mov webm wmv flv
m4v 3gp mp3 wav flac ogg opus m4a aac wma pdf doc docx xls xlsx ppt pptx odt ods odp rtf hwp hwpx txt md csv
tsv log json xml yaml yml toml ini cfg conf html htm css js mjs ts jsx tsx py rb pl php java kt c cpp h hpp
cs go rs swift sh bash ps1 bat cmd vbs exe dll msi so dylib apk ipa jar class deb rpm iso img dmg vmdk ova
zip rar 7z tar gz tgz bz2 xz zst eml msg pst mbox ics vcf db sqlite sql bak tmp torrent pcap pcapng lnk
kml kmz gpx epub mobi srt vtt key pem crt cer der p12 pfx
""".split())

# ------------------------------------------------------------------ text clean-up
_DEFANG_RE = re.compile(r"(?i)^hxxps?\b|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\[at\]|\(at\)|\[@\]|\[:\]|\[://\]")
_DEFANG = ((r"(?i)^hxxp", "http"), (r"\[://\]", "://"), (r"\[:\]", ":"),
           (r"(?i)\s*(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))\s*", "."),
           (r"(?i)\s*(?:\[at\]|\(at\)|\[@\])\s*", "@"))
_NAMED_EMAIL_RE = re.compile(r"^[^<>]{0,200}<([^<>@\s]+@[^<>@\s]+)>$")


def _refang(v: str) -> str:
    if _DEFANG_RE.search(v):
        for pat, rep in _DEFANG:
            v = re.sub(pat, rep, v)
    return v


# ------------------------------------------------------------------ simple shapes
_URL_RE = re.compile(r"^(?i:https?)://\S+$")
_BARE_URL_RE = re.compile(r"^(\[[0-9a-fA-F:.]+\]"
                          r"|[^\s/:@?#\\\[\]]+\.[^\s/:@?#\\\[\]]+)(?::(\d{1,5}))?([/?#]\S*)?$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_ASN_RE = re.compile(r"^(?i:AS)\s?\d{1,10}$")
_HASH_LENGTHS = {32: "md5", 40: "sha1", 56: "sha224", 64: "sha256", 96: "sha384", 128: "sha512"}
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_DOMAIN_HINT_RE = re.compile(r"^[^\s/@:]+\.[^\s/@:]+$")
_W3W_RE = re.compile(r"^(?:///)?[^\W\d_]{2,30}(?:\.[^\W\d_]{2,30}){2}$")
_VERSION_RE = re.compile(r"^[vV]?\d+(?:\.\d+)+(?:[-+.]?\w+)?$")
# Known identifiers that are neither a user name nor a phone number: CVE, analytics ids, MGRS.
_ID_RE = re.compile(r"^(?:(?i:CVE)-\d{4}-\d{4,}|(?:G|GTM|AW|DC)-[A-Z0-9]{5,12}|UA-\d{4,10}-\d{1,4}"
                    r"|\d{1,2}[C-HJ-NP-X][A-HJ-NP-Z]{2}(?:\d\d){1,5})$")


def file_extension(text: str) -> str:
    """The extension when ``text`` looks like a file name with a well-known extension, else ""."""
    ext = text.rpartition(".")[2].lower()
    return ext if "." in text.strip(".") and "\n" not in text and ext in FILE_EXTENSIONS else ""


def _known_tld(host: str) -> bool:
    tld = host.rstrip(".").rpartition(".")[2].lower()
    try:
        tld = tld.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    return tld in TLDS or tld in _RESERVED_TLDS


# ------------------------------------------------------------------ numbers
_PHONE_RE = re.compile(r"^\+?[\d\s().\-/]{7,28}$")
_PHONE_EXT_RE = re.compile(r"(?i)\s*(?:,|;ext=|ext\.?|extension|내선)\s*\d{1,6}$")
_RRN_RE = re.compile(r"(?<!\d)(\d{2})(\d{2})(\d{2})(?:\s?[-–]\s?|\s)([1-8])\d{6}(?!\d)")
_SSN_RE = re.compile(r"(?<![\d-])(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])")
_CARD_RE = re.compile(r"^(?:[2-6]\d{3}([ -]?)\d{4}\1\d{4}\1\d{4}|3[47]\d{2}([ -]?)\d{6}\2\d{5})$")
_BIZ_RE = re.compile(r"^\d{3}-\d{2}-\d{5}$")
_CORP_RE = re.compile(r"^\d{6}-\d{7}$")
_DATE_RES = (re.compile(r"^(?P<y>(?:19|20)\d\d)([-./ ]?)(?P<m>\d{2})\2(?P<d>\d{2})$"),
             re.compile(r"^(?P<y>(?:19|20)\d\d)[-./] ?(?P<m>\d{1,2})[-./] ?(?P<d>\d{1,2})\.?$"),
             re.compile(r"^(?P<d>\d{1,2})[-./](?P<m>\d{1,2})[-./](?P<y>(?:19|20)\d\d)$"),
             re.compile(r"^(?P<m>\d{1,2})[-./](?P<d>\d{1,2})[-./](?P<y>(?:19|20)\d\d)$"))


def _date(y: int, m: int, d: int) -> dt.date | None:
    try:
        return dt.date(y, m, d)
    except ValueError:
        return None


def _is_date(v: str) -> bool:
    return any(m and _date(int(m["y"]), int(m["m"]), int(m["d"])) for m in (rx.match(v) for rx in _DATE_RES))


def _luhn(digits: str) -> bool:
    total = 0
    for i, c in enumerate(reversed(digits)):
        n = int(c) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def _checksum(digits: str, weights: tuple[int, ...], extra: int = 0) -> int:
    return sum(int(c) * w for c, w in zip(digits, weights, strict=False)) + extra


def _biz_ok(digits: str) -> bool:
    """Korean business registration number (10 digits)."""
    s = _checksum(digits, (1, 3, 7, 1, 3, 7, 1, 3, 5), int(digits[8]) * 5 // 10)
    return (10 - s % 10) % 10 == int(digits[9])


def _rrn(yy: str, mm: str, dd: str, code: str) -> bool:
    """Plausible birth date of a Korean resident registration number. The check digit is no help:
    numbers given out since October 2020 have none. Company registration numbers have the same
    form; most start with 1101 11 and 0, or would mean a person of more than 110 years."""
    born = _date((1900 if code in "1256" else 2000) + int(yy), int(mm), int(dd))
    today = dt.date.today()
    return born is not None and born <= today and today.year - born.year <= 110


def sensitive_kind(text: str) -> str:
    """``kr_rrn`` | ``us_ssn`` | ``payment_card`` when ``text`` holds such a number, else ""."""
    n = unicodedata.normalize("NFKC", str(text)).translate(_INVISIBLE).strip()
    if any(_rrn(*m.groups()) for m in _RRN_RE.finditer(n)):
        return "kr_rrn"
    if re.fullmatch(r"\d{13}", n) and n[6] in "12345678" and _rrn(n[:2], n[2:4], n[4:6], n[6]) \
            and (11 - _checksum(n, (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)) % 11) % 10 == int(n[12]):
        return "kr_rrn"
    if _SSN_RE.search(n):
        return "us_ssn"
    if _CARD_RE.match(n) and _luhn(re.sub(r"\D", "", n)):
        return "payment_card"
    return ""


def _phone(n: str) -> str | None:
    """Digits of a phone number (``+`` kept or restored from ``00``), or None."""
    tel = n.lower().startswith("tel:")
    v = _PHONE_EXT_RE.sub("", n[4:] if tel else n).strip()
    v = re.sub(r"^(\+\d{1,3}[\s-]?)\(0\)", r"\1", v)
    digits = re.sub(r"\D", "", v)
    if not _PHONE_RE.match(v) or not 7 <= len(digits) <= 17:
        return None
    if _is_date(v) or _BIZ_RE.match(v) or _CORP_RE.match(v) or re.fullmatch(r"\d+\.\d+", v):
        return None
    if v == digits and len(digits) == 15 and _luhn(digits):      # IMEI
        return None
    if v.startswith("00") and len(digits) >= 10:
        v = "+" + digits[2:]
    elif v.startswith("+"):
        v = "+" + digits
    else:
        return digits
    return re.sub(r"^\+820", "+82", v)


# ------------------------------------------------------------------ places
_NUM = r"\d{1,3}(?:\.\d+)?"
_DEC_RE = re.compile(rf"^([NS])?\s*([+-]?{_NUM})\s*°?\s*([NS])?\s*([,;\s])\s*"
                     rf"([EW])?\s*([+-]?{_NUM})\s*°?\s*([EW])?$", re.IGNORECASE)
_DMS_ONE = r"(\d{1,3})\s*[°\s]\s*(\d{1,2})\s*['′’\s]\s*(?:(\d{1,2}(?:\.\d+)?)\s*(?:[\"″”]|''|′′)?)?\s*"
_DMS_RE = re.compile(rf"^{_DMS_ONE}([NS])\s*[,;\s]?\s*{_DMS_ONE}([EW])$", re.IGNORECASE)
_OLC = "23456789CFGHJMPQRVWX"
_OLC_RE = re.compile(rf"^[{_OLC}]{{8}}\+[{_OLC}]{{2,7}}$")


def _geo(v: str) -> str | None:
    """``lat,lon`` for decimal pairs, degrees-minutes-seconds, ``geo:`` URIs and full plus codes."""
    if v[:4].lower() == "geo:":
        v = ",".join(v[4:].split(";")[0].split("?")[0].split(",")[:2])
    if _OLC_RE.match(v.upper()):
        code, lat, lon, step = v.upper().replace("+", "")[:10], -90.0, -180.0, 20.0
        for i in range(0, 10, 2):
            lat, lon = lat + _OLC.index(code[i]) * step, lon + _OLC.index(code[i + 1]) * step
            step /= 20
        return f"{lat + step * 10:.6f},{lon + step * 10:.6f}"
    if m := _DEC_RE.match(v):
        n1, lat_s, n2, sep, e1, lon_s, e2 = m.groups()
        ns, ew = (n1 or n2 or "").upper(), (e1 or e2 or "").upper()
        if sep.isspace() and not (ns and ew) and not ("." in lat_s and "." in lon_s):
            return None                     # two plain numbers, not a position
        lat, lon = float(lat_s), float(lon_s)
    elif m := _DMS_RE.match(v):
        g = m.groups()
        parts = [float(x or 0) for x in (*g[:3], *g[4:7])]
        if max(parts[1], parts[2], parts[4], parts[5]) >= 60:
            return None
        lat, lon = parts[0] + parts[1] / 60 + parts[2] / 3600, parts[3] + parts[4] / 60 + parts[5] / 3600
        ns, ew = g[3].upper(), g[7].upper()
    else:
        return None
    return f"{-lat if ns == 'S' else lat:.6f},{-lon if ew == 'W' else lon:.6f}"


# ------------------------------------------------------------------ crypto addresses
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_RE = re.compile(rf"^[13T][{_B58}]{{25,34}}$")
_BECH32_RE = re.compile(r"^(?:bc1[ac-hj-np-z02-9]{11,71}|BC1[AC-HJ-NP-Z02-9]{11,71})$")
_ETH_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_XMR_RE = re.compile(rf"^[48][0-9AB][{_B58}]{{93}}$")


def _b58check(v: str) -> bool:
    num = 0
    for c in v:
        num = num * 58 + _B58.index(c)
    try:
        raw = num.to_bytes(25, "big")
    except OverflowError:
        return False
    sha = hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()
    return sha[:4] == raw[21:] and raw[0] == {"1": 0x00, "3": 0x05, "T": 0x41}[v[0]]


# ------------------------------------------------------------------ names
_ORG_RE = re.compile(
    r"^(?:\((?:주|유|사|재)\)|주식회사|유한회사|유한책임회사|재단법인|사단법인|농업회사법인)"
    r"|(?:\((?:주|유)\)|주식회사|유한회사|시청|구청|군청|도청|교육청|경찰서|대학교|협회|재단|공사|공단)$"
    r"|[\s,](?:(?i:inc|incorporated|ltd|limited|llc|llp|plc|corp|corporation|gmbh|company|holdings"
    r"|university|foundation|s\.a\.|s\.p\.a|sarl|pty|co)|AG|SA|AB|BV|NV|KK|SE|Oy)\.?$")


def _foreign_letters(v: str) -> bool:
    """Any letter outside the Latin script: names and words, hardly ever an account name."""
    return any(c.isalpha() and not c.isascii() and "LATIN" not in unicodedata.name(c, "") for c in v)


def _words(v: str) -> list[str]:
    ws = v.split()
    return ws if all(all(c.isalpha() or c in ".'’-·" for c in w) and w[0].isalpha() for w in ws) else []


# ------------------------------------------------------------------ detection
def _try(type_: str, value: str | None) -> tuple[str, str] | None:
    try:
        return None if value is None else (type_, normalize(type_, value))
    except (InvalidEntity, ValueError):
        return None


def _plain_url(v: str) -> str:
    """Drop the default port, so ``http://h:80/`` is not a second node beside ``http://h/``."""
    return re.sub(r"(?i)^(http://[^/?#]+):80(?=[/?#]|$)|^(https://[^/?#]+):443(?=[/?#]|$)",
                  lambda m: m[1] or m[2], v)


def _dotted(v: str) -> tuple[list[tuple[str, str] | None], bool]:
    """Candidates for ``a.b`` without spaces, and whether a plain keyword is the better guess."""
    if v.startswith("///") and _W3W_RE.match(v):
        return [], True
    if not _DOMAIN_HINT_RE.match(v):
        return [], False
    if _known_tld(v):
        return [_try("domain", v)], False
    return [], bool(file_extension(v) or _VERSION_RE.match(v) or _W3W_RE.match(v))


def _bare_url(v: str) -> list[tuple[str, str] | None]:
    """``instagram.com/jack``, ``example.com:8443``, ``10.0.0.1:8080``."""
    m = _BARE_URL_RE.match(v)
    if not m or not (m[2] or m[3]):
        return []
    host = m[1].strip("[]")
    try:
        ip = str(ipaddress.ip_address(host))
    except ValueError:
        if not _known_tld(host):
            return []
        url = _try("url", _plain_url(f"{'http' if m[2] == '80' else 'https'}://{v}"))
        return [url, _try("domain", host)] if url else []
    url = _try("url", _plain_url(f"http://{v}"))
    return [url, _try("ip", ip)] if m[3] else [_try("ip", ip), url]


def _numbers(n: str) -> tuple[list[tuple[str, str] | None], bool]:
    """Candidates for an all-number input, and whether a plain keyword is the better guess."""
    digits = re.sub(r"\D", "", n)
    phone = _try("phone", _phone(n))
    if _BIZ_RE.match(n):
        return ([_try("organization", n)], False) if _biz_ok(digits) else ([], True)
    if _CORP_RE.match(n):
        return [_try("organization", n)], False
    if n == digits and len(digits) == 10 and digits[0] != "0" and _biz_ok(digits):
        return [phone, _try("organization", n)], False
    if n.isdigit() and len(n) > 12:             # an id or a timestamp
        return [], True
    return [phone], phone is None and bool(re.fullmatch(r"[\d\s.,/+-]+", n))


def detect(text: str) -> list[dict[str, str]]:
    """Ranked candidates, best first. Never raises for odd input; empty list for empty input."""
    v = str(text).translate(_INVISIBLE).strip()
    if not v or len(v) > _MAX_INPUT:
        return []
    kind = sensitive_kind(v)
    if kind:
        t = _try("keyword", v)
        return [{"type": t[0], "value": t[1], "sensitive": kind}] if t else []
    v = _refang(v)
    if m := _NAMED_EMAIL_RE.match(v):
        v = m[1]
    if v[:7].lower() == "mailto:":
        v = v[7:].split("?")[0]
    n = unicodedata.normalize("NFKC", v)            # full-width digits, ㈜
    cands: list[tuple[str, str] | None] = []
    keyword_first = False
    if _URL_RE.match(v):
        cands.append(_try("url", _plain_url(v)))
    elif _EMAIL_RE.match(v):
        cands.append(_try("email", v))
    elif (geo := _try("geo", _geo(n))) is not None:
        cands.append(geo)
    else:
        cands += [_try("ip", v), _try("netblock", v) if "/" in v else None]
        if not any(cands):
            cands += _bare_url(v)
        if _ASN_RE.match(v):
            cands.append(_try("asn", v.replace(" ", "")))
        if _BECH32_RE.match(v):
            cands.append(_try("crypto_address", v.lower()))
        elif _ETH_RE.match(v) or _XMR_RE.match(v) or (_B58_RE.match(v) and _b58check(v)):
            cands.append(_try("crypto_address", v))
        if _HEX_RE.match(v) and len(v) in _HASH_LENGTHS:
            cands.append(_try("hash", v))
        if not any(cands):
            more, keyword_first = _dotted(v)
            nums, plain = _numbers(n)
            cands += more + nums
            keyword_first = not any(more) and (keyword_first or plain)
    cands += _names(v, n, keyword_first or bool(_ID_RE.match(v)))
    if n.isdigit() and len(n) < 7:
        cands.append(_try("asn", n))
    if _DOMAIN_HINT_RE.match(v) and not file_extension(v) and v[-1].isalpha() \
            and not any(c and c[0] == "ip" for c in cands):
        cands.append(_try("domain", v))             # a top-level domain we do not know
    if _B58_RE.match(v):
        cands.append(_try("crypto_address", v))     # mistyped: the checksum is wrong
    out: list[dict[str, str]] = []
    for c in dict.fromkeys(c for c in cands if c is not None):
        out.append({"type": c[0], "value": c[1]})
    return out


def typed_value(type_: str, text: str) -> str:
    """``text`` as a value of the type the investigator chose; raises InvalidEntity."""
    for c in detect(text):
        if c["type"] == type_:
            return c["value"]
    v = str(text).translate(_INVISIBLE).strip()
    if type_ == "url" and _known_tld(v) and (t := _try("url", f"https://{_refang(v)}")):
        return t[1]
    return normalize(type_, v)


def _names(v: str, n: str, keyword_first: bool) -> list[tuple[str, str] | None]:
    """The free-text types in the order that suits the writing."""
    user, word = _try("username", v), _try("keyword", v)
    words = _words(n)
    foreign = _foreign_letters(v)
    if not v.startswith("@") and _ORG_RE.search(n):
        return [_try("organization", v), word, user]
    if foreign and "@" not in v:
        return [word, _try("person", v) if words else None, _try("organization", v), user]
    if len(words) > 1:
        return [word, _try("person", v) if len(words) <= 4 else None, _try("organization", v)]
    return [word, user] if keyword_first else [user, word]
