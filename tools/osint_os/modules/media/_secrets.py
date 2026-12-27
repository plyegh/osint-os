"""Recognises secrets in the text of a code or a picture: keys, passwords, logins, recovery phrases.

The caller keeps nothing of such a text but the kind (``_notes.SECRETS``). A harmless text that is taken for
a secret costs a second look at the picture; a key in the case ends up in archives, reports and AI answers.
So the rules prefer to withhold too much. Pure functions; every regex is linear or has a small limit.

Three steps: known formats (``_RULES``) give the exact kind. Then a text whose whole form is a payment, a
ticket or a contact is let through. In all others a word for a secret with a value (``_secret_words.py``) and
a run of 20 or more characters that looks random (``_secret_runs.py``) are secrets, known or not. No list is
complete: a password without a word for it, or a rare language, is not found.

The text is brought into one form first (``forms``): NFKC, no invisible characters, then percent, JSON and
HTML escapes undone again and again. Base64 pieces are read too. ``bip39/`` holds the English and Korean
word lists of recovery phrases (MIT, see source.json); other languages are recognised by their shape.
"""

from __future__ import annotations

import base64
import contextlib
import html
import re
import unicodedata
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote

from . import _secret_runs as runs
from . import _secret_words as words

MAX_ROUNDS = 12         # of escapes within escapes; more is a way to hide something
DEPTH = 2               # of encodings within encodings
_SPREAD = frozenset({"recovery_phrase", "private_key", "possible_key"})      # often written on many lines
_WORDS_DIR = Path(__file__).with_name("bip39")
_B58 = "1-9A-HJ-NP-Za-km-z"
#: shown as nothing, but not in the Unicode categories for that: fillers, joiners, variation selectors
_BLANK = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u2800\u3164\uffa0\ufe00-\ufe0f\U000e0100-\U000e01ef]")
_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})|%u([0-9a-fA-F]{4})|\\([nrt/\"\\])")

_PROXIES = (r"ss|ssr|ssd|vless|vmess|trojan(?:-go)?|tuic|hysteria2?|hy2|naive\+https|naive\+quic"
            r"|socks[45]?a?h?|snell|juicity|anytls|mieru|wg|wireguard|awg|vpn|openvpn|clash|clashmeta"
            r"|sing-box"
            r"|shadowrocket|nekoray|v2rayng?|outline")
_KEY_NAME = (r"(?:client|shared|app|consumer)?[ _-]?secret(?:[ _-]?(?:access)?[ _-]?key)?"
             r"|(?:api|access|private|secret|spend|view|sym|preshared|signing|encryption|auth|license"
             r"|recovery"
             r"|master|aes)[ _-]?key"
             r"|(?:access|auth|refresh|bearer|session|id|login|api|bot)[ _-]?token|psk")
_PHRASE = (r"(?:seed|recovery|secret|backup|mnemonic|wallet)[ _-]?(?:phrases?|words?|seed)|mnemonic"
           r"|니모닉|복구 ?(?:구문|문구|단어)")
#: words that also stand for other things: what follows must have the length of a phrase, or its words
_MAYBE_PHRASE = re.compile(
    r"(?<![^\W\d_])(?:seeds?|phrase|frase|semilla|semente|시드(?: ?(?:구문|문구|단어))?|助记词|助記詞"
    r"|ニーモニック"
    r"|(?:リカバリー|シード)フレーズ|復元フレーズ|мнемо\w{0,10}|(?:сид|seed)[ -]?фраза|merkspruch|backup"
    r"|wallet)"
    r"[^\n:]{0,30}[:：\s]([^\0]{20,2000})", re.IGNORECASE)

#: In the order in which they are tried. ``i`` in front: capital letters do not matter.
_RULES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (kind, re.compile(rx, re.IGNORECASE | re.MULTILINE if fold == "i" else re.MULTILINE))
    for kind, fold, rx in (
        ("two_factor", "i", r"\botpauth|\bmotp://|\bphonefactor:|\boktaverify:|\bduo://|\bmfa://"
                            r"|[?&]secret=[a-z2-7]{16,}"),
        ("private_key", "i", r"PRIVATE KEY|openssh-key-v1|b3BlbnNzaC1rZXktdjE|PuTTY-User-Key-File"
                             r"|OpenVPN Static key|<(?:key|tls-auth|tls-crypt(?:-v2)?)>"
                             r"|\bAGE-SECRET-KEY-|\bn(?:crypt)?sec1[02-9ac-hj-np-z]{50}"
                             r"|(?:^|\s)\[(?:interface|peer)\]\s|\b(?:private|preshared)key\s*="
                             r"|\bur:[a-z0-9-]+/|\b[a-z_]{3,20}_wallet:[^\n]{0,2000}(?:key|seed)="),
        ("private_key", "", rf"\b[xyztuvYZUVLd](?:prv|tpv|gpv)[{_B58}]{{40}}"
                            rf"|(?<![{_B58}])6P[{_B58}]{{56}}(?![{_B58}])"
                            rf"|(?<![{_B58}])[5KL9cQT6][{_B58}]{{50,51}}(?![{_B58}])"
                            r"|^MII[A-Za-z0-9+/\s]{100,8000}={0,2}$"),
        ("esim", "i", r"\bLPA:1\$|^1\$[\w.-]+\.\w+\$"),
        ("login", "i", r"\btg://(?:login|passport)|\bt\.me/login/|\bsgnl://linkdevice"
                       r"|\btsdevice:|\bFIDO:/|(?:^|[#=/\s,\"])\d@[a-z0-9+/=]{20,}|/linked_devices\b"
                       r"|\bdiscord(?:app)?\.com/ra/|\bs\.team/q|\bline(?:\.me/R|:/)/au/|\bviber://activate"
                       r"|\blogin\.weixin\.qq\.com/|\bweixin\.qq\.com/x/"
                       r"|\bwire://(?:access|start-(?:sso|login))"
                       r"|\bnostrconnect:|\bbunker://|\bnostr\+walletconnect:"
                       r"|\bopenid(?:4vp|-credential-offer)?:"
                       r"|\bsiopv2:|\beudi-|\bwc:[0-9a-f-]{20,}@\d|\bslack\.com/z-app"
                       r"|(?:qr|device|magic|one-?time|auto)[_-]?(?:code)?[_/-]?"
                       r"(?:log[_-]?in|sign[_-]?in|auth)\b"
                       r"|(?:log[_-]?in|sign[_-]?in|auth)[/_-]?(?:qr|device|magic)|link[_-]?device"
                       r"|(?:device|magic)[_-]?link(?![a-z-])"
                       r"|\blnurl1[02-9ac-hj-np-z]{20}"),
        ("token", "", r"\beyJ[\w-]{5,}\.[\w-]{2,}|\bgh[pousr]_\w{20}|\bgithub_pat_"
                      r"|\bgl(?:pat|dt|rt|ptt)-[\w-]{10}"
                      r"|\b[srp]k_(?:live|test)_\w{10}"
                      r"|\bsk-(?:(?:ant|proj|or|svcacct|admin)-[\w-]{16}|(?=[A-Za-z]*\d)[A-Za-z0-9]{20})"
                      r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}|\bAIza[\w-]{30}|\bya29\.|\bxox[a-z]-|\bxapp-"
                      r"|\bnpm_\w{30}|\bpypi-\w{30}|\bhf_\w{20}"
                      r"|\bdckr_pat_|\bSG\.[\w-]{16,}\.|\btskey-|\bshp(?:at|ss|ca|pa)_|\bcashu[AB][\w-]{20}"
                      r"|(?<!\d)\d{8,10}:AA[\w-]{30}|\bdop_v1_|\bops_eyJ|\bA3-[A-Z0-9]{6}-[A-Z0-9]{6}-"),
        ("token", "i", r"\b(?:bearer|basic)\s+(?=\S*\d)[\w.~+/-]{16,}|\bhooks\.slack\.com/|/api/webhooks/\d"
                       r"|[?&#;](?:token|jwt|auth|sid|sessionid|otp|ticket_token|x-(?:amz|goog)-signature)"
                       r"=(?!\d{1,12}(?:[&\s#]|$))[^&\s]{8,}"),
        ("password", "i", rf"\b(?:{_PROXIES})://|\b(?:ssr?|vmess|vless|trojan):[a-z0-9+/_=-]{{16}}"
                          r"|\bauthkey=|\blndconnect://"),
        ("pairing", "i", r"\bMT:[0-9A-Z.-]{19}|\bX-HM://|\bDPP:[^\n]{0,200}\bK:|^90\d{50,}$"
                         r"|^(?:G\$M|Z):[^\n]{0,200}\$[DI]:|\bbitwarden:|\bonepassword:"
                         r"|[\"']pop[\"']\s*:"),
        ("health", "i", r"\bHC1:(?=[0-9a-z$%*+./:-]{6})|\bshc:/|\bHCERT:|\bDIVOC\b"),
        ("id_document", "i", r"^@?\s{0,3}(?:ANSI \d|AAMVA)|\bmdoc:|\bmdoc-openid4vp:"),
        ("id_document", "", r"^(?=[A-Z0-9<]*<)[PIACV][A-Z<][A-Z<]{3}[A-Z0-9<]{25}"),
        ("private_key", "i", rf"(?<![a-z])(?:{_KEY_NAME})[\"']?\s*[:=]\s*[\"']?[^\s\"']{{6}}"),
        # text recognition leaves out a "=" or ":" that stands by itself
        ("private_key", "i", rf"(?<![a-z])(?:{_KEY_NAME})\s+(?=\S{{0,40}}\d)[a-z0-9+/=_.-]{{16}}"),
        ("possible_key", "", r"(?<![\w+/=])(?=[A-Za-z+/]*\d)(?=[a-z0-9+/]*[A-Z])[\w+/-]{43}=(?!=)"),
        ("recovery_phrase", "i", rf"(?<![^\W\d_])(?:{_PHRASE})[\"']?\s*[:=]\s*[\"'\[]*"
                                 r"[^\s\"'\[][^\n]{11}"),
    ))
_WHOLE = re.compile(r"(?:0x)?(?:[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})|\d{48}|\d{96}", re.IGNORECASE)
_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]{1,20}:(?!//)|^[^\W\d_]{2,12}\s*[:=]\s*", re.IGNORECASE)
_NUMBERS = re.compile(r"^\[\s*\d{1,3}(?:\s*,\s*\d{1,3}){31,}\s*,?\s*\]$")       # a key as a list of bytes
_SOLANA = re.compile(rf"[{_B58}]{{86,88}}")

#: name:password@host. With ``://``: a number behind the colon that is a port is none.
_USERINFO = re.compile(r"//[^\s/?#@:]*:(?!\d{1,5}(?:[/?#]|$))[^\s@]{0,1000}@|//[^\s/?#@]{16,1000}@",
                       re.MULTILINE)
_PAIR = re.compile(r"(?<![^\s\"'<>(,;=:])([!-9;-~]{1,64}):([^\s:@/]{1,128})@[\w\[-]")
#: What stands before a colon and an address without being a user name ("Email:kim@example.org").
_LABELS = frozenset((
    "mailto email e mail to from cc bcc reply sip sips xmpp acct im skype msteams jabber "
    "matrix contact kontakt info web www internet pref home work office press support "
    "help sales smtp sub body subject n fn adr tel cell org note url uri http https mms "
    "sms facetime paypal pay zelle interac pix upi id line kakao telegram instagram "
    "twitter ask booking bookings reservation reservations rsvp tickets ticket order "
    "orders inquiry inquiries enquiries admin attendee organizer uid correo courriel name "
    "type other business personal private cn ").split())


_FUNCTION_WORDS = frozenset("the and for you your our with are das der die und les des pour una para".split())
_COUNTS = frozenset({12, 13, 15, 18, 20, 21, 24, 25, 33})       # BIP39; Monero, SLIP-39
_ENUMERATION = re.compile(r"(?<![^\W_])\d{1,2}\s?[.):\]-]?")
_WORD = re.compile(r"[^\W\d_]+")
_MARKS = re.compile(r"[\"'`,;|\[\](){}<>=_/\\+&*#•·-]")
_B64 = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")


_PAYMENT = re.compile(
    r"(?i:bitcoin|bitcoincash|litecoin|dogecoin|dash|ethereum|tron|solana|monero|ripple|xrpl?|cardano"
    r"|lightning"
    r"|pay)[:](?://)?[\w:-]{8,2000}(?:@\w{1,20})?(?:/\w{1,40})?(?:\?[^\s]{0,1000})?")
#: The whole text is one of these: the payment codes of EMV, EPC and Switzerland, of WeChat, UPI and Alipay,
#: a boarding pass. They hold account numbers, not passwords.
_PUBLIC_FORM = re.compile(
    r"0002010[12]?\d[\w.:/@ &*,'()+#?=%-]{10,2000}|BCD\n00[12]\n[\s\S]{5,1000}|SPC\n0[12]\d\d\n[\s\S]{5,2000}"
    r"|wxp://f2f\w{10,80}|upi://pay\?\S{5,1000}|https://qr\.alipay\.com/\w{5,80}(?:\?\S{0,300})?"
    r"|M[1-4][A-Z][A-Z .'-]{0,20}/[A-Z][\x20-\x7e]{20,500}")
_CONTACT = re.compile(r"(?:BEGIN:V(?:CARD|CALENDAR|EVENT)|MECARD:|MATMSG:|BIZCARD:)", re.IGNORECASE)
#: pictures, public keys and running numbers of a contact or an event
_CONTACT_DATA = re.compile(
    r"^(?:item\d{1,3}\.)?(?:PHOTO|LOGO|SOUND|KEY|UID|PRODID|REV|X-[\w-]{1,60})[;:][^\n]*(?:\n[ \t][^\n]*)*"
    r"|(?:(?<=PHOTO)|(?<=LOGO))[;:][A-Za-z0-9+/=\s;:-]{20,}", re.IGNORECASE | re.MULTILINE)
_SMS_CODE = re.compile(r"^\[(?:Web ?발신|국제발신|Web)[^\]\n]{0,20}\][^\S\n]*(?:\d{4,8}"
                       r"|\d{3}[ -]\d{3})$", re.I | re.M)
_FOUR = re.compile(r"(?i)[a-z]{4}(?: [a-z]{4}){3}")         # an app password of Google
_COMMON = frozenset("free wifi here only with from this that your open cafe menu good best shop sale work "
                    "stay "
                    "home come next door more than mind step room floor have been what when keep "
                    "calm".split())


def _undo(s: str) -> str:
    """One layer of escapes less."""
    def char(m: re.Match[str]) -> str:
        code = m[1] or m[2]
        return chr(int(code, 16)) if code else {"n": "\n", "r": "\n", "t": "\t"}.get(m[3], m[3])
    return html.unescape(_ESCAPE.sub(char, unquote(s, errors="replace")))


def _plain(s: str, between: str = "") -> str:
    """NFKC without anything invisible. ``between`` stands for control characters."""
    s = unicodedata.normalize("NFKC", s.replace("\r\n", "\n").replace("\r", "\n"))
    s = _BLANK.sub("", s).replace("\u2028", "\n").replace("\u2029", "\n")
    # each character is looked up once, however often it stands in the text
    kinds = {c: unicodedata.category(c) for c in set(s) if c not in "\n\t"}
    return s.translate({ord(c): between if kind == "Cc" else "" for c, kind in kinds.items()
                        if kind in ("Cc", "Cf", "Cs", "Co", "Cn")}).strip()


def forms(s: str) -> tuple[list[str], bool]:
    """(the text in one form, then with one layer of escapes after the other undone; nothing is left)."""
    out: dict[str, None] = {}
    for _ in range(MAX_ROUNDS):
        for between in ("", " "):
            out[_plain(s, between)] = None
        after = _undo(s)
        if after == s:
            return list(out), True
        s = after
    return list(out), False


@lru_cache(maxsize=1)
def _lists() -> tuple[tuple[frozenset[str], frozenset[str]], ...]:
    """(words, their first four letters, which are enough for a wallet) of each list."""
    out = []
    for name in ("english", "korean"):
        try:
            text = (_WORDS_DIR / f"{name}.txt").read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        words = frozenset(unicodedata.normalize("NFKC", text).split())
        out.append((words, frozenset(w[:4] for w in words)))
    return tuple(out)


def _listed(words: list[str]) -> bool:
    """12 words in a row of which 10 are on one list, or 12 that are shortened to four letters."""
    for known, short in _lists():
        full = [w in known for w in words]
        if sum(w in known or w in short for w in words) < 10:
            continue
        cut = [a or w in short for a, w in zip(full, words, strict=True)]
        for i in range(len(words) - 11):
            if sum(full[i:i + 12]) >= 10 or all(cut[i:i + 12]):
                return True
    return False


def _short_word(w: str) -> bool:
    if w.isascii():
        return 3 <= len(w) <= 9 and w not in _FUNCTION_WORDS
    name = unicodedata.name(w[0], "")
    if name.startswith("CJK"):
        return len(w) == 1
    return not name.startswith("HANGUL") and 2 <= len(w) <= 9       # Korean: by the list only


def _cut_up(s: str) -> list[str]:
    """The words of ``legalwinnerthank...``: letters without spaces that are on the English list."""
    known = _lists()[0][0] if _lists() else frozenset()
    for run in re.findall(r"[a-z]{36,300}", s):
        best: list[list[str] | None] = [[]] + [None] * len(run)
        for end in range(3, len(run) + 1):
            for n in range(3, min(8, end) + 1):
                if (before := best[end - n]) is not None and run[end - n:end] in known:
                    best[end] = [*before, run[end - n:end]]
                    break
        if whole := best[-1]:
            return whole
    return []


def _all_listed(found: list[str], least: int) -> bool:
    return len(found) >= least and any(all(w in known for w in found) for known, _ in _lists())


def words_of_a_phrase(s: str) -> bool:
    """Nothing but words of one list: beside a part of a recovery phrase that is another part."""
    return _all_listed(_WORD.findall(s.casefold()), 1)


def _numbered_words(s: str) -> bool:
    """``2 winner 8 useful ... 6 sausage``: a numbered list of which text recognition has lost a part."""
    found = re.findall(r"(?<!\w)\d{1,2}[.):]?\s?([^\W\d_]{3,8})(?!\w)", s)
    return len(found) >= 7 and any(
        5 * sum(w in known for w in found) >= 4 * len(found) for known, _ in _lists())


def _long_run(s: str, least: int) -> int:
    """How many short words in small letters stand in a row, over lines; 0 below ``least``."""
    best = n = 0
    for w in _MARKS.sub(" ", _ENUMERATION.sub(" ", s)).split():
        n = n + 1 if _WORD.fullmatch(w) and w == w.casefold() and _short_word(w) else 0
        best = max(best, n)
    return best if best >= least else 0


def recovery_phrase(s: str, shape: bool = True) -> bool:
    """``shape``: also 12, 15, ... short words of no list, when there is nothing else in the text."""
    apart = re.sub(r"([a-z])([A-Z])", r"\1 \2", s)
    s = s.casefold()
    s = s.translate({ord(c): None for c in set(s) if unicodedata.category(c) == "Mn"})
    for text in dict.fromkeys((s, apart.casefold())):
        found = _WORD.findall(text)
        if _listed(found) or _listed([w for w in found if len(w) > 1]) or _listed(_cut_up(text)):
            return True
    if (m := _MAYBE_PHRASE.search(s)) and (_long_run(m[1], 11) or _all_listed(
            _WORD.findall(m[1]), 3 if len(m[1]) < 80 else 6)):
        return True
    if _numbered_words(s):
        return True
    if (shape or apart == s) and _all_listed(_WORD.findall(_SCHEME.sub("", s)), 6):     # half of a phrase
        return True
    if not shape:
        return 24 <= _long_run(s, 24) <= 26 or "\n" not in s and apart == apart.casefold() and _shape_only(s)
    return _shape_only(s)


def _shape_only(s: str) -> bool:
    rest = _MARKS.sub(" ", _ENUMERATION.sub(" ", _SCHEME.sub("", s)))
    words = rest.split()
    return len(words) in _COUNTS and all(_WORD.fullmatch(w) and _short_word(w) for w in words)


def name_and_password(s: str) -> bool:
    if _USERINFO.search(s):
        return True
    for m in _PAIR.finditer(s):
        name = m[1].lower()
        if m[1][0].isupper() and re.fullmatch(r"[a-z]+(?:[._-][a-z]+){0,3}", m[2]):     # Room:kim@example.org
            continue
        if not (re.search(r"[a-z]", name) or not m[2].isdigit()) or _LABELS & set(re.split(r"[\W_]+", name)):
            continue
        return True
    return False


def _known(s: str, shape: bool) -> str | None:
    """The formats we know by name."""
    for kind, rx in _RULES:
        if rx.search(s):
            return kind
    if not _PAYMENT.fullmatch(s) and name_and_password(s):
        return "password"
    left = runs.without_known(s).strip()
    whole = _SCHEME.sub("", left).strip()
    if any(_WHOLE.fullmatch(re.sub(r"[\s:,.-]", "", x)) or _SOLANA.fullmatch(x) for x in (left, whole)) \
            or _NUMBERS.match(s) or "BEGIN PGP MESSAGE" in s:
        return "possible_key"
    return "recovery_phrase" if recovery_phrase(s, shape) else None


def _unknown(s: str, runs_too: bool = True) -> str | None:
    """A secret without a known format: by the word before it, or because it looks random (``runs_too``)."""
    if _PUBLIC_FORM.fullmatch(s):
        return None
    urls = [m[0] for m in runs.URL.finditer(s)][:50]
    if _SMS_CODE.search(s):
        return "password"
    if runs_too and (kind := next(filter(None, map(runs.address, urls)), None)):
        return kind
    contact = _CONTACT.match(s) is not None
    if contact:
        s = _CONTACT_DATA.sub(" ", s)
    s = runs.URL.sub(" ", s)
    if kind := words.labelled(s):
        return kind
    known_out = runs.without_known(s)
    if words.CARD_CODE.search(s) or words.BACKWARDS.search(s) or (
            not contact and words.beside_a_name(known_out)):
        return "password"
    if not runs_too:                    # decoded: an id may hold another one
        return None
    if runs.random_run(known_out):
        return "possible_key"
    if (m := _FOUR.fullmatch(s.strip())) and len(_COMMON & set(w := m[0].lower().split())) < 2 and not (
            _all_listed([x for x in w if x in _lists()[0][0]] if _lists() else [], 2)):
        return "possible_key"
    if re.match(r"(?i)wifi\s*[:;]", s) and any(words.code_like(w) for w in s.split()[1:]):
        return "password"
    return None


def _encoded_texts(s: str) -> Iterator[str]:
    """What base64, base32 and hex pieces say, when that is text."""
    def tries(piece: str) -> Iterator[bytes]:
        raw = piece.rstrip("=").replace("-", "+").replace("_", "/")
        with contextlib.suppress(ValueError):
            yield base64.b64decode(raw + "=" * (-len(raw) % 4))
        with contextlib.suppress(ValueError):
            yield base64.b32decode(raw + "=" * (-len(raw) % 8), casefold=True)
        with contextlib.suppress(ValueError):
            yield bytes.fromhex(raw)

    for m in list(_B64.finditer(s))[:50]:
        for data in tries(m[0]):
            text = data.decode("utf-8", "replace")
            readable = sum(c.isprintable() or c in "\r\n\t" for c in text)
            if readable * 10 >= len(text) * 9 or b"openssh-key" in data:
                yield text


def secret_kind(s: str, *, shape: bool = True, depth: int = DEPTH) -> str | None:
    """What kind of secret is in the text, a key of ``_notes.SECRETS``, or None."""
    texts, done = forms(s)
    for text in texts:
        if kind := _known(text, shape):
            return kind
    if not done:
        return "possible_key"
    if depth:
        for text in {texts[0], texts[-1]}:
            for inner in _encoded_texts(text):
                if kind := secret_kind(inner, shape=shape, depth=depth - 1):
                    return kind
    for text in texts:
        if kind := _unknown(text, depth == DEPTH):
            return kind
    return None


_BLOCK = re.compile(r"BEGIN [A-Z ]{0,30}(?:PRIVATE KEY|PGP MESSAGE)")
_ONE_PIECE = re.compile(r"[A-Za-z0-9+/=_-]{8,}")


def _piece(line: str) -> bool:
    """A line that can be a part of a key: one piece with letters and digits, or in no usual case."""
    line = line.strip()
    return bool(_ONE_PIECE.fullmatch(line)) and (words.code_like(line, 8) or runs.is_random(line, 12))


def _shape(line: str) -> str:
    """``4821-9931 7712-0043`` as ``0-0 0-0``; a line of letters only has none that could be compared."""
    shape = re.sub(r"[0a]*0[0a]*", "0", re.sub(r"[^\W\d_]", "a", re.sub(r"\d", "0", line.strip())))
    return shape if "0" in shape else line


def _over_lines(lines: list[str], found: dict[int, str]) -> None:
    """Secrets that take more than one line: a word for it with the value below, and wrapped keys."""
    at = [i for i, x in enumerate(lines) if x.strip()]
    for n, i in enumerate(at):
        if i in found or not words.may_be_label(lines[i]):
            continue
        for far, j in enumerate(at[n + 1:n + 4]):
            if j in found or far and not (words.strong(lines[j]) or _piece(lines[j])):
                continue
            if kind := secret_kind(f"{lines[i]}\n{lines[j]}", shape=False):
                found[j] = kind
                if kind == "recovery_phrase":
                    found[i] = kind
                for k in at[at.index(j) + 1:]:              # a list of codes below one word
                    if _shape(lines[k]) != _shape(lines[j]):
                        break
                    found.setdefault(k, kind)
                break
    row: list[int] = []
    for i in [*at, -1]:
        if i >= 0 and _ONE_PIECE.fullmatch(lines[i].strip()):
            row.append(i)
            continue
        if len(row) > 1 and any(_piece(lines[j]) for j in row):
            kind = next((found[j] for j in row if j in found), None) or secret_kind(
                "".join(lines[j].strip() for j in row), shape=False)
            if kind:
                found.update({j: kind for j in row if j not in found and _piece(lines[j])})
        row = []


def without_secrets(text: str, word: str) -> tuple[str, list[str]]:
    """(``text`` of a picture with ``word`` in place of the lines that hold a secret, the kinds). When a key
    or a recovery phrase is spread over lines, nothing of the text is left."""
    lines = text.split("\n")
    found: dict[int, str] = {}
    block = False
    for i, line in enumerate(lines):
        block = (block or bool(_BLOCK.search(line)))
        if block:
            found[i] = "private_key"
            block = not re.search(r"(?:^|-|\s)END ", line)
        elif words.WIFI.search(line):
            found[i] = "password"
        elif line.strip() and (kind := secret_kind(line, shape=False)):
            found[i] = kind
    _over_lines(lines, found)
    kinds = [*dict.fromkeys(found[i] for i in sorted(found))]
    texts, _ = forms("\n".join(x for i, x in enumerate(lines) if i not in found))
    kind = next((k for x in texts if (k := _known(x, False))), None)
    if kind in _SPREAD:
        return word, [*dict.fromkeys([*kinds, kind])]
    return "\n".join(word if i in found else x for i, x in enumerate(lines)), kinds
