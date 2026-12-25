"""Recognises secrets in the text of a code or a picture: keys, passwords, logins, recovery phrases.

The caller keeps nothing of such a text but the kind (``_notes.SECRETS``). A harmless text that is taken for
a secret costs a second look at the picture; a key in the case ends up in archives, reports and AI answers.
So the rules prefer to withhold too much. Pure functions; every regex is linear or has a small limit.

The text is brought into one form first (``forms``): NFKC, no invisible characters, then percent, JSON and
HTML escapes undone again and again. Base64 pieces are read too. ``bip39/`` holds the English and Korean
word lists of recovery phrases (MIT, see source.json); other languages are recognised by their shape.
"""

from __future__ import annotations

import base64
import html
import re
import unicodedata
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote

MAX_ROUNDS = 12         # of escapes within escapes; more is a way to hide something
_SPREAD = frozenset({"recovery_phrase", "private_key", "possible_key"})      # often written on many lines
_WORDS_DIR = Path(__file__).with_name("bip39")
_B58 = "1-9A-HJ-NP-Za-km-z"
#: shown as nothing, but not in the Unicode categories for that: fillers, joiners, variation selectors
_BLANK = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u2800\u3164\uffa0\ufe00-\ufe0f\U000e0100-\U000e01ef]")
_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})|%u([0-9a-fA-F]{4})|\\([nrt/\"\\])")

_PROXIES = (r"ss|ssr|ssd|vless|vmess|trojan(?:-go)?|tuic|hysteria2?|hy2|naive\+https|naive\+quic"
            r"|socks[45]?a?h?|snell|juicity|anytls|mieru|wg|wireguard|awg|vpn|openvpn|clash|clashmeta|sing-box"
            r"|shadowrocket|nekoray|v2rayng?|outline")
_LOCK_WORDS = r"pass[ _-]?(?:word|wd|phrase|code)|pwd|pw|pin(?:[ _-]?code)?|contrase[nñ]a|kennwort|passwort" \
            r"|mot de passe|пароль|パスワード|暗証番号|密码|密碼"
_KEY_NAME = (r"(?:client|shared|app|consumer)?[ _-]?secret(?:[ _-]?(?:access)?[ _-]?key)?"
             r"|(?:api|access|private|secret|spend|view|sym|preshared|signing|encryption|auth|license|recovery"
             r"|master|aes)[ _-]?key"
             r"|(?:access|auth|refresh|bearer|session|id|login|api|bot)[ _-]?token|psk")
_PHRASE = (r"(?:seed|recovery|secret|backup|mnemonic|wallet)[ _-]?(?:phrases?|words?|seed)|seed|mnemonic"
           r"|(?:니모닉|복구 ?(?:구문|문구|단어)|시드 ?(?:구문|문구)?)")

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
                       r"|(?:device|magic)[_-]?link"
                       r"|\blnurl1[02-9ac-hj-np-z]{20}"),
        ("token", "", r"\beyJ[\w-]{5,}\.[\w-]{2,}|\bgh[pousr]_\w{20}|\bgithub_pat_"
                      r"|\bgl(?:pat|dt|rt|ptt)-[\w-]{10}"
                      r"|\b[srp]k_(?:live|test)_\w{10}"
                      r"|\bsk-(?:(?:ant|proj|or|svcacct|admin)-[\w-]{16}|[A-Za-z0-9]{32})"
                      r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}|\bAIza[\w-]{30}|\bya29\.|\bxox[a-z]-|\bxapp-|\bnpm_\w{30}|\bpypi-\w{30}|\bhf_\w{20}"
                      r"|\bdckr_pat_|\bSG\.[\w-]{16,}\.|\btskey-|\bshp(?:at|ss|ca|pa)_|\bcashu[AB][\w-]{20}"
                      r"|\b\d{8,10}:AA[\w-]{30}|\bdop_v1_|\bops_eyJ|\bA3-[A-Z0-9]{6}-[A-Z0-9]{6}-"),
        ("token", "i", r"\b(?:bearer|basic)\s+(?=\S*\d)[\w.~+/-]{16,}|\bhooks\.slack\.com/|/api/webhooks/\d"
                       r"|[?&#;](?:token|jwt|auth|sid|sessionid|otp|ticket_token|x-(?:amz|goog)-signature)"
                       r"=[^&\s]{8,}"),
        ("password", "i", rf"\b(?:{_PROXIES})://|\b(?:ssr?|vmess|vless|trojan):[a-z0-9+/_=-]{{16}}"
                          r"|\bauthkey=|(?:^|[?&;,\s])pass\s?=\s?\S|^pass:"),
        ("pairing", "i", r"\bMT:[0-9A-Z.-]{19}|\bX-HM://|\bDPP:[^\n]{0,200}\bK:|^90\d{50,}$"
                         r"|^(?:G\$M|Z):[^\n]{0,200}\$[DI]:|\bbitwarden:|\bonepassword:"
                         r"|[\"']pop[\"']\s*:"),
        ("health", "i", r"\bHC1:|\bshc:/|\bHCERT:|\bDIVOC\b"),
        ("id_document", "i", r"^@?\s{0,3}(?:ANSI \d|AAMVA)|\bmdoc:|\bmdoc-openid4vp:"),
        ("id_document", "", r"^(?=[A-Z0-9<]*<)[PIACV][A-Z<][A-Z<]{3}[A-Z0-9<]{25}"),
        ("private_key", "i", rf"(?<![a-z])(?:{_KEY_NAME})[\"']?\s*[:=]\s*[\"']?[^\s\"']{{6}}"),
        # text recognition leaves out a "=" or ":" that stands by itself
        ("private_key", "i", rf"(?<![a-z])(?:{_KEY_NAME})\s+(?=\S{{0,40}}\d)[a-z0-9+/=_.-]{{16}}"),
        ("possible_key", "", r"(?<![\w+/=])(?=[A-Za-z+/]*\d)(?=[a-z0-9+/]*[A-Z])[\w+/-]{43}=(?!=)"),
        ("password", "i", r"(?<![a-z])(?:password|passwd|passphrase|passcode|pwd)\s+"
                          r"(?=\S{0,40}\d)(?=\S{0,40}[a-z])\S{6}"),
        ("password", "i", rf"(?<![a-z])(?:{_LOCK_WORDS})[\"']?\s*(?:is\s|[:=])\s*[\"']?\S"
                          r"|(?:비밀 ?번호|비번|암호|패스워드|핀 ?번호)[\"']?"
                          r"\s*(?:는|은)?\s*[:=]?\s*[\"']?[a-z0-9!@#$%^&*][!-~]{2}"),
        ("recovery_phrase", "i", rf"(?<![^\W\d_])(?:{_PHRASE})[\"']?\s*[:=]\s*[\"'\[]*"
                                 r"[^\s\"'\[][^\n]{11}"),
    ))
_WHOLE = re.compile(r"(?:0x)?(?:[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})|\d{48}|\d{96}", re.IGNORECASE)
_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]{1,20}:(?!//)|^[^\W\d_]{2,12}\s*[:=]\s*", re.IGNORECASE)
_NUMBERS = re.compile(r"^\[\s*\d{1,3}(?:\s*,\s*\d{1,3}){31,}\s*,?\s*\]$")       # a key as a list of bytes
_PRODUCT_KEY = re.compile(r"(?=.*[A-Z])(?:[A-Z0-9]{4,6}-){4,7}[A-Z0-9]{4,6}", re.IGNORECASE)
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
    return "".join("" if (kind := unicodedata.category(c)) in ("Cf", "Cs", "Co", "Cn") else between
                   if kind == "Cc" and c not in "\n\t" else c for c in s).strip()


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


def recovery_phrase(s: str, shape: bool = True) -> bool:
    """``shape``: also 12, 15, ... short words of no list, when there is nothing else in the text."""
    s = "".join(c for c in s.casefold() if unicodedata.category(c) != "Mn")
    if _listed(_WORD.findall(s)):
        return True
    if not shape:
        return False
    rest = _MARKS.sub(" ", _ENUMERATION.sub(" ", _SCHEME.sub("", s)))
    words = rest.split()
    return len(words) in _COUNTS and all(_WORD.fullmatch(w) and _short_word(w) for w in words)


def _name_and_password(s: str) -> bool:
    if _USERINFO.search(s):
        return True
    for m in _PAIR.finditer(s):
        name = m[1].lower()
        if not (re.search(r"[a-z]", name) or not m[2].isdigit()) or _LABELS & set(re.split(r"[\W_]+", name)):
            continue
        return True
    return False


def _in_one_form(s: str, shape: bool) -> str | None:
    for kind, rx in _RULES:
        if rx.search(s):
            return kind
    if _name_and_password(s):
        return "password"
    whole = _SCHEME.sub("", s).strip()
    if any(_WHOLE.fullmatch(re.sub(r"[\s:,.-]", "", x)) or _PRODUCT_KEY.fullmatch(x) or _SOLANA.fullmatch(x)
           for x in (s, whole)) or _NUMBERS.match(s):
        return "possible_key"
    return "recovery_phrase" if recovery_phrase(s, shape) else None


def _base64_texts(s: str) -> Iterator[str]:
    for m in list(_B64.finditer(s))[:50]:
        raw = m[0].rstrip("=").replace("-", "+").replace("_", "/")
        try:
            data = base64.b64decode(raw + "=" * (-len(raw) % 4))
        except ValueError:
            continue
        text = data.decode("utf-8", "replace")
        readable = sum(c.isprintable() or c in "\r\n\t" for c in text)
        if readable * 10 >= len(text) * 9 or b"openssh-key" in data:
            yield text


def secret_kind(s: str, *, shape: bool = True, depth: int = 2) -> str | None:
    """What kind of secret is in the text, a key of ``_notes.SECRETS``, or None."""
    texts, done = forms(s)
    for text in texts:
        if kind := _in_one_form(text, shape):
            return kind
    if not done:
        return "possible_key"
    if depth:
        for text in {texts[0], texts[-1]}:
            for inner in _base64_texts(text):
                if kind := secret_kind(inner, shape=shape, depth=depth - 1):
                    return kind
    return None


def without_secrets(text: str, word: str) -> tuple[str, list[str]]:
    """(``text`` of a picture with ``word`` in place of the lines that hold a secret, the kinds). When a key
    or a recovery phrase is spread over lines, nothing of the text is left."""
    kinds: dict[str, None] = {}
    out = []
    for line in text.split("\n"):
        kind = secret_kind(line, shape=False)
        if kind:
            kinds[kind] = None
        out.append(word if kind else line)
    kind = secret_kind("\n".join(x for x in out if x != word), shape=False)
    if kind in _SPREAD:
        return word, [*dict.fromkeys([*kinds, kind])]
    return "\n".join(out), list(kinds)
