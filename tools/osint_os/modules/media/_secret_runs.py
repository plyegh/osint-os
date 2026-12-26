"""Runs that look random (keys, tokens, encoded data), and what is known to be harmless though it looks so.

``random_run`` finds 20 or more characters that no word, date or serial number has: how long one kind of
character (small letters, capitals, digits) goes on before the next begins tells them apart. ``without_known``
takes out public things first: addresses of crypto currencies, transaction ids, checksums that are called so,
UUIDs, public keys. ``address`` looks at the parts of a web address one by one. Pure functions, no network.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

from ._secret_words import ANY

_B58 = "1-9A-HJ-NP-Za-km-z"
_I = re.IGNORECASE
_CHUNK = re.compile(r"[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
_VOWELS = frozenset("aeiouyAEIOUY")
LONG = 20

_UUID = r"(?<![0-9a-f])[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}(?![0-9a-f])"
_CHECKSUM = (r"(?:sha-?(?:1|2|3|224|256|384|512)|md5|blake[23][bs]?|checksum|check sum|digest|fingerprint"
             r"|btih"
             r"|integrity|crc-?32|hash|commit|tx ?id|transaction(?: id| hash)?|tx|block|체크섬|해시|지문"
             r"|지갑 거래"
             r"|pr[üu]fsumme|хеш|校验和|ハッシュ)")
_KNOWN = tuple(re.compile(rx, flags) for rx, flags in (
    (_UUID, _I),
    (r"(?<![0-9a-zA-Z])0x[0-9a-f]{40}(?![0-9a-z])", _I),
    (rf"(?<![0-9A-Za-z]){_CHECKSUM}(?![a-z])[^\n]{{0,40}}?[:= )\-/][\s\"'`]{{0,3}}(?:0x)?"
     r"[0-9a-f][0-9a-f:]{30,190}(?![0-9a-z])", _I),
    (r"(?<![0-9A-Za-z])SHA(?:256|512|384)[:-][A-Za-z0-9+/]{43,86}={0,2}(?![0-9A-Za-z])", 0),       # SSH, SRI
    (r"(?<![0-9a-z])[0-9a-f]{32,128}(?= [ *][\w.()-]{1,100}\.\w{1,8})", _I),        # sha256sum
    (r"(?<![0-9a-z])(?:bc|tb|ltc|addr|stake|cosmos|osmo|celestia|npub|note|nprofile|nevent|naddr|age)1"
     r"[02-9ac-hj-np-z]{11,120}(?![0-9a-z])", _I),
    (r"(?<![0-9a-z])ln(?:bc|tb)[0-9a-z]{20,2000}", _I),
    (r"(?<![0-9A-Za-z])(?:Qm[1-9A-HJ-NP-Za-km-z]{44}|baf[a-z2-7]{50,60})(?![0-9A-Za-z])", 0),
    (rf"(?<![0-9A-Za-z])[48][0-9AB][{_B58}]{{93}}(?![0-9A-Za-z])", 0),              # Monero
    (r"(?<![\w-])(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\w{1,20}"
     r"|sk-ssh-\S{1,40}) AAAA[A-Za-z0-9+/]{10,4000}={0,2}", 0),
    (r"-----BEGIN (?:[A-Z ]{0,30}PUBLIC KEY(?: BLOCK)?|CERTIFICATE|PGP SIGNATURE)-----[^-]{0,4000}", 0),
    (r"(?<![0-9a-z])[a-z2-7]{56}\.onion", _I),
    (r"(?<!\d)(?:19|20)\d{6}T\d{6}Z?", 0),
))
_B58_TOKEN = re.compile(rf"(?<![0-9A-Za-z])[{_B58}]{{25,44}}(?![0-9A-Za-z])")
_IBAN = re.compile(r"(?<![0-9A-Za-z])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?(?![0-9A-Za-z])")
_SIGNS = re.compile(r"[*#!@%$^&~?|;<>(){}`]")
_HEX_GROUPS = re.compile(r"(?<![0-9a-z:])[0-9a-f]{8}(?:[ -][0-9a-f]{8}){3,31}(?![0-9a-z])"
                         r"|(?<![0-9a-z:])[0-9a-f]{4}(?:[ -][0-9a-f]{4}){7,31}(?![0-9a-z])"
                         r"|(?<![0-9a-z:])[0-9a-f]{2}(?:[ :-][0-9a-f]{2}){15,127}(?![0-9a-z])", _I)
_TOKEN = re.compile(r"[!-~]{20,}")
_SPLIT = re.compile(r"[^A-Za-z0-9]+")


def _public(v: str) -> bool:
    """A base58 text that is an address: the checksum holds, or it has the 32 bytes of a Solana address."""
    if len(v) in (43, 44):
        n = 0
        for c in v:
            n = n * 58 + "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".index(c)
        return 31 * 8 < n.bit_length() <= 256 and _pace(v) <= 4
    try:
        from ..person.crypto import classify  # late: a broken person package must not stop media
    except ImportError:
        return False
    return bool(classify(v).get("valid"))


def _iban(v: str) -> bool:
    v = v.replace(" ", "")
    return int("".join(str(int(c, 36)) for c in v[4:] + v[:4])) % 97 == 1


def without_known(s: str) -> str:
    """What is harmless though it looks random is taken out, unless a word for a secret stands before it."""
    for rx in _KNOWN:
        s = rx.sub(lambda m: m[0] if ANY.search(m[0][:60]) else " ", s)
    s = _IBAN.sub(lambda m: " " if _iban(m[0]) else m[0], s)
    return _B58_TOKEN.sub(lambda m: " " if _public(m[0]) else m[0], s)


def _pace(s: str) -> float:
    """Mean length of the pieces of one kind of character."""
    return len(s) / max(1, len(_CHUNK.findall(s)))


def _word(p: str) -> bool:
    """A word or a number, however long. Letters without vowels are neither."""
    if p.isdigit():
        return True
    if not p.isalpha():
        return False
    chunks = _CHUNK.findall(p)
    if len(chunks) > 1:                 # RegenSommerHaus
        return len(p) / len(chunks) > 3.4 or len(p) < 8
    return len(p) < LONG or sum(c in _VOWELS for c in p) >= 0.22 * len(p)


def is_random(tok: str, least: int = LONG) -> bool:
    """``tok`` without spaces: are ``least`` characters of it neither words nor numbers nor short groups?"""
    parts = [p for p in _SPLIT.split(tok) if p]
    if len(set(_SIGNS.findall(tok))) > 2 and _pace("".join(parts)) < 3 and sum(map(len, parts)) >= least:
        return True                     # base85
    odd = [p for p in parts if not _word(p)]
    rest = "".join(odd)
    if len(rest) < least or _pace(rest) > 4 and not re.fullmatch(r"(?=.*\d)[0-9a-f]{20,}"
                                                                 r"|(?=.*\d)[0-9A-F]{20,}", rest):
        return False
    longest = max(map(len, odd))
    mixed = any(c.islower() for c in rest) and any(c.isupper() for c in rest)
    return longest >= min(12, least) or mixed and 5 * len(rest) >= 3 * len(tok)


def random_run(s: str) -> bool:
    """``s``: text without addresses and without what is known (``without_known``)."""
    for m in _HEX_GROUPS.finditer(s):
        if any(c.isdigit() for c in m[0]) and any(c.isalpha() for c in m[0]):
            return True
    return any(is_random(m[0]) for m in _TOKEN.finditer(s))


# ---------------------------------------------------------------- web addresses
URL = re.compile(r"(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{1,30}://[^\s<>\"'`{}|]+", _I)
_PARTS = re.compile(r"([a-z][a-z0-9+.-]*)://([^/?#\\]*)([^?#]*)(?:\?([^#]*))?(?:#(.*))?", _I | re.DOTALL)
_SAFE_HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z]{2,24}", _I)
_SAY_SECRET = frozenset((
    "key keys apikey accesskey secret token tokens accesstoken code auth authorization oauth session "
    "sessionid "
    "sess phpsessid jsessionid sid sig signature sign pass password passwd passcode passwort pwd pw pin otp "
    "invite invitation reset login signin signon magic verify verification verifier confirm activate "
    "activation recover "
    "recovery unlock jwt macaroon credential credentials nonce authkey sso bearer hmac bot webhook webhooks "
    "refresh impersonate").split())
_PASS = frozenset("pass password passwd passcode passwort pwd pw pin otp secret".split())
_ONE_TIME = frozenset("reset login signin magic verify verification confirm activate activation recover "
                      "recovery "
                      "unlock otp invite invitation oauth".split())
_OTHER_CODE = frozenset((       # country_code=, promo_code=, product_key=
    "promo coupon discount country lang language product item sku zip postal post currency area event color "
    "colour "
    "store shop hs airport city region bar qr source campaign ref referral utm search keyword sort "
    "map").split())
_COUNTED = re.compile(          # ids that sites add to count visitors
    r"(?:utm_\w+|[a-z]*clid|igsh(?:id)?|si|mibextid|_ga|_gl|_branch_match_id|share_?id|trk|tracking_?id|cid"
    r"|mc_[ce]id|story_fbid|spm|ref_?src|from)", _I)
_PUBLIC_IDS = frozenset((       # sites where a long id is the name of a public page
    "google.com google.co.kr goo.gl forms.gle youtube.com youtu.be instagram.com facebook.com fb.com fb.me "
    "tiktok.com "
    "spotify.com spotify.link apple.com naver.com naver.me kakao.com kakao.co.kr amazon.com amazon.de "
    "amazon.co.uk "
    "amazon.co.jp twitter.com x.com t.co linkedin.com pinterest.com reddit.com medium.com ipfs.io dweb.link "
    "github.com gitlab.com etherscan.io mempool.space blockstream.info blockchain.com solscan.io "
    "tronscan.org "
    "typeform.com surveymonkey.com wechat.com weixin.qq.com alipay.com wikipedia.org wikimedia.org "
    "archive.org "
    "bit.ly microsoft.com office.com notion.site figma.com canva.com airbnb.com booking.com ebay.com "
    "coupang.com "
    "threads.net arcgis.com line.me telegram.org t.me").split())
_PUBLIC_PATH = frozenset("tx txid transaction transactions block blocks commit commits blob tree address "
                         "ipfs ipns "
                         "sha256 checksum sha512 md5".split())


def _names(s: str) -> set[str]:
    return {w.lower() for w in _CHUNK.findall(s)} | {re.sub(r"[^a-z0-9]", "", s.lower())}


def _on_list(host: str) -> bool:
    parts = re.sub(r":\d+$", "", host.lower()).split(".")
    return any(".".join(parts[-n:]) in _PUBLIC_IDS for n in (2, 3))


def _coded(v: str, least: int = 8) -> bool:
    """A short token: letters and digits in a mix no name or date has."""
    odd = "".join(p for p in _SPLIT.split(v) if p and not _word(p))
    return len(odd) >= least and _pace(odd) <= 4 and any(map(str.isalpha, odd))


def _secret_value(names: set[str], v: str, one_time: bool) -> bool:
    """The value of a parameter whose name speaks of a secret."""
    tight = _SPLIT.sub("", v)
    if names & _PASS:
        return len(tight) >= 4 and (any(c.isdigit() for c in tight) or len(tight) >= 8)
    if v.isdigit():
        return 4 <= len(v) <= 12 if one_time or "otp" in names else len(v) > 12
    if _coded(v):
        return True
    mixed = any(map(str.isdigit, tight)) and any(map(str.isalpha, tight))
    words = [p for p in _SPLIT.split(v) if p and _word(p) and p.isalpha()]
    return mixed and len(tight) >= 10 and not words and not re.fullmatch(r"[A-Za-z]+\d{1,4}", tight) \
        or tight.isalpha() and len(tight) >= 12 and _pace(tight) < 3


def address(url: str) -> str | None:
    """Kind of secret when a part of the address is one: by the name before it, or because it looks random."""
    m = _PARTS.match(url)
    if m is None:
        return None
    host = m[2].rpartition("@")[2]
    user = m[2].rpartition("@")[0]
    if user and "." not in user and (_coded(user, 6) or re.search(r"(?=.*[a-z])(?=.*[A-Z]).*\d", user)):
        return "password"
    listed = _on_list(host)
    segments = [unquote(x) for x in m[3].split("/") if x]
    pairs, bare = [], []
    for part in re.split("[&;]", f"{m[4] or ''}&{m[5] or ''}"):
        name, eq, value = part.partition("=")
        if eq:
            pairs.append((unquote(name), unquote(value)))
        elif part:
            bare += [unquote(x) for x in part.split("/") if x]
    said: set[str] = set().union(*map(_names, segments)) if segments else set()
    one_time = bool(said & _ONE_TIME)
    before = ""
    for x in [*segments, "", *bare]:
        speaks = _names(before) & _SAY_SECRET and len(before) <= 30
        if speaks and _secret_value(set(), x, False) and not listed:
            return "token"
        clean = without_known(x) if before.lower() not in _PUBLIC_PATH else ""
        if not listed and is_random(clean.strip() or "-"):
            return "token"
        before = x
    for name, v in pairs:
        names = _names(name)
        if names & _SAY_SECRET and not names & _OTHER_CODE and not _COUNTED.fullmatch(name) and (
                _secret_value(names, v, one_time or bool(names & _ONE_TIME))):
            return "password" if names & _PASS else "token"
        if not listed and not _COUNTED.fullmatch(name) and "://" not in v and (
                is_random(re.sub(r"\s", "", without_known(v)) or "-")):
            return "token"
    return None


def public_part(url: str) -> str | None:
    """Scheme and host of a web address; None when they cannot be told for certain."""
    m = re.fullmatch(r"(https?)://([^/?#]+)(?:[/?#].*)?", url.strip(), _I | re.DOTALL)
    if m is None or "\\" in url or not _SAFE_HOST.fullmatch(host := re.sub(r":\d{1,5}$", "", m[2])) \
            or not host.lower().endswith(".onion") and any(is_random(p) for p in host.split(".")):
        return None
    return f"{m[1].lower()}://{host.lower()}/"
