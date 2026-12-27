"""media.link_info — what a link says by itself: when it was made, where it leads, who shared it (offline).

Nothing is opened or asked. Three things are read from the text of the address:

* **Times** in numbers that count from a known moment. A number that gives a time outside 2006 to tomorrow
  gives none. Sources, each read for this module:

  - X: bits 22 and up are milliseconds since 1288834974657 (``twepoch`` and ``timestampLeftShift`` in
    https://github.com/twitter-archive/snowflake/blob/snowflake-2010/src/main/scala/com/twitter/service/snowflake/IdWorker.scala).
    Older posts and accounts were counted one by one: their small numbers say nothing.
  - Discord: the same with 1420070400000 (https://docs.discord.com/developers/reference, "Snowflakes").
  - Mastodon: bits 16 and up are milliseconds since 1970
    (https://github.com/mastodon/mastodon/blob/main/lib/mastodon/snowflake.rb).
  - UUID version 1, 6 and 7: RFC 9562, sections 5.1, 5.6, 5.7; its test vectors are in our tests.
  - MongoDB ObjectId: the first 4 bytes are seconds since 1970
    (https://github.com/mongodb/specifications/blob/master/source/bson-objectid/objectid.md).
  - ULID: 48 bits of milliseconds since 1970 in base32 (https://github.com/ulid/spec).
  - TikTok: seconds since 1970 in bits 32 and up. TikTok documents this nowhere: ``unconfirmed``.

  24 hex digits need not be an ObjectId, and one random value in seven gives a time that could be true: this
  one is ``unconfirmed`` too.
* **The target** inside a redirect or safe-link wrapper, up to ``MAX_DEPTH`` layers. The rest of a wrapper is
  not kept.
* **Parts for tracking and sharing**, by name from a list (``_PARTS``); their values are not repeated.

The address is untrusted. Of a target that holds a secret only scheme and host are kept (``_secrets.py``), and
an id is left out when the address holds one. Pure text work: linear, 4096 characters at most.
"""

from __future__ import annotations

import base64
import binascii
import re
import time
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote, urlsplit

from ...core.detect import mask_sensitive
from ...core.entities import Entity, Finding, InvalidEntity, normalize
from ...core.module import Context, Module
from ._common import is_subdomain, mk, rel
from ._notes import SECRETS, say
from ._secret_runs import public_part
from ._secrets import secret_kind

MAX_DEPTH = 5
MAX_PAIRS = 200         # parameters of one address
MAX_TIMES = 10
FIRST = datetime(2006, 1, 1, tzinfo=UTC).timestamp()
X_EPOCH, DISCORD_EPOCH = 1288834974657, 1420070400000
#: The oldest X posts and all accounts until 2016 were counted one by one (10 and 11 digits)
_LEAST = 1 << 40
UNCONFIRMED = frozenset({"tiktok_video", "objectid"})

_N = r"([1-9][0-9]{9,19})(?![0-9])"
_X = ("x.com", "twitter.com", "fxtwitter.com", "vxtwitter.com", "fixupx.com")
_DISCORD = ("discord.com", "discordapp.com", "discordapp.net")
#: (hosts, pattern on the path, kinds of its groups)
_IDS: tuple[tuple[tuple[str, ...], re.Pattern[str], tuple[str, ...]], ...] = tuple(
    (hosts, re.compile(rx, re.ASCII), kinds) for hosts, rx, kinds in (
        (_X, rf"/(?:i/(?:web/)?|\w{{1,20}}/)status(?:es)?/{_N}", ("x_post",)),
        (_X, rf"/i/user/{_N}", ("x_account",)),
        (_DISCORD, rf"/channels/(?:@me|{_N})/{_N}/{_N}",
         ("discord_server", "discord_channel", "discord_message")),
        (_DISCORD, rf"/channels/(?:@me|{_N})(?:/{_N})?/?$", ("discord_server", "discord_channel")),
        (_DISCORD, rf"/(?:ephemeral-)?attachments/{_N}/{_N}/", ("discord_channel", "discord_file")),
        (_DISCORD, rf"/(?:users|avatars|banners)/{_N}", ("discord_account",)),
        (_DISCORD, rf"/icons/{_N}/", ("discord_server",)),
        (("tiktok.com",), rf"/(?:@[\w.]{{1,40}}/(?:video|photo)|v|embed(?:/v2)?|player/v1)/{_N}",
         ("tiktok_video",))))
#: Any site can run Mastodon. Not these, whose addresses look alike.
_MASTODON = re.compile(rf"/(?:web/)?(?:@[\w.-]{{1,64}}(?:@[\w.-]{{1,253}})?|statuses"
                       rf"|(?:ap/)?users/[\w.-]{{1,64}}/statuses)/{_N}(?:/embed)?/?", re.ASCII)
_NOT_MASTODON = (*_X, "tiktok.com", "threads.net", "threads.com", "youtube.com", "medium.com")
_UUID = re.compile(r"(?<![0-9A-Za-z])([0-9a-f]{8})-([0-9a-f]{4})-([167])([0-9a-f]{3})-[89ab][0-9a-f]{3}"
                   r"-[0-9a-f]{12}(?![0-9A-Za-z])", re.IGNORECASE)
_OBJECTID = re.compile(r"(?<![0-9A-Za-z-])(?:[0-9a-f]{24}|[0-9A-F]{24})(?![0-9A-Za-z-])")
_B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_ULID = re.compile(rf"(?<![0-9A-Za-z-])(?:[0-7][{_B32}]{{25}}|[0-7][{_B32.lower()}]{{25}})(?![0-9A-Za-z-])")


def _moment(seconds: float, now: float) -> str | None:
    """ISO time, or None when nobody can have made the link then."""
    if not FIRST <= seconds <= now + 86400:
        return None
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _seconds(kind: str, number: int) -> float:
    if kind == "mastodon_post":
        return (number >> 16) / 1000
    if kind == "tiktok_video":
        return number >> 32
    if number < _LEAST:
        return 0
    return ((number >> 22) + (X_EPOCH if kind.startswith("x_") else DISCORD_EPOCH)) / 1000


def _general(text: str) -> Iterator[tuple[str, str, float]]:
    """(kind, id, seconds) of the ids that are the same everywhere."""
    for m in _UUID.finditer(text):
        a, b, version, c = m.groups()
        if version == "7":
            seconds = int(a + b, 16) / 1000
        else:                           # 100 ns since 15 October 1582
            seconds = (int(c + b + a if version == "1" else a + b + c, 16) - 0x01B21DD213814000) / 1e7
        yield "uuid", m[0], seconds
    for m in _OBJECTID.finditer(text):
        if not m[0].isdigit():
            yield "objectid", m[0], int(m[0][:8], 16)
    for m in _ULID.finditer(text):
        n = 0
        for c in m[0][:10].upper():
            n = n * 32 + _B32.index(c)
        yield "ulid", m[0], n / 1000


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return ""


def _on(host: str, sites: tuple[str, ...]) -> bool:
    return any(is_subdomain(host, s) for s in sites)


def _pairs(query: str) -> list[tuple[str, str]]:
    """Name and value of each parameter; a ``+`` stays, it belongs to the address within."""
    parts = (p.partition("=") for p in re.split("[&;]", query, maxsplit=MAX_PAIRS)[:MAX_PAIRS])
    return [(unquote(n), unquote(v, errors="replace")) for n, _, v in parts if v]


def times(url: str, now: float) -> list[dict[str, Any]]:
    """What the numbers in the address say about when: ``{kind, time, id, unconfirmed?}``."""
    host, p = host_of(url), urlsplit(url)
    found: list[tuple[str, str, float]] = []
    for hosts, rx, kinds in _IDS:
        if _on(host, hosts) and (m := rx.match(p.path)):
            found += [(k, v, _seconds(k, int(v))) for k, v in zip(kinds, m.groups(), strict=True) if v]
            break
    if (m := _MASTODON.fullmatch(p.path)) and not _on(host, _NOT_MASTODON):
        found.append(("mastodon_post", m[1], _seconds("mastodon_post", int(m[1]))))
    pairs = _pairs(p.query)
    if _on(host, _X):
        found += [("x_account", v, _seconds("x_account", int(v))) for n, v in pairs
                  if n == "user_id" and re.fullmatch(r"[1-9][0-9]{9,19}", v)]
    # what is an address itself is looked at on its own
    for text in (unquote(p.path), *(v for _, v in pairs if "://" not in v)):
        found += _general(text)
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for kind, number, seconds in found:
        if when := _moment(seconds, now):
            entry = {"kind": kind, "time": when, "id": number}
            out.setdefault((kind, number), entry | ({"unconfirmed": True} if kind in UNCONFIRMED else {}))
    kept = list(out.values())[:MAX_TIMES]
    if kept and secret_kind(url):       # an id can be a part of the secret
        for entry in kept:
            del entry["id"]
    return kept


# ---------------------------------------------------------------- wrappers
#: (host, start of the path, parameters with the target, name of the service)
_WRAPPERS: tuple[tuple[str, str, tuple[str, ...], str], ...] = (
    ("google.*", "/url", ("q", "url"), "Google"),
    ("l.facebook.com", "/l.php", ("u",), "Facebook"),
    ("lm.facebook.com", "/l.php", ("u",), "Facebook"),
    ("l.messenger.com", "/l.php", ("u",), "Messenger"),
    ("l.instagram.com", "/", ("u",), "Instagram"),
    ("l.threads.com", "/", ("u",), "Threads"),
    ("l.threads.net", "/", ("u",), "Threads"),
    ("youtube.com", "/redirect", ("q",), "YouTube"),
    ("vk.com", "/away.php", ("to",), "VK"),
    ("out.reddit.com", "/", ("url",), "Reddit"),
    ("t.umblr.com", "/redirect", ("z",), "Tumblr"),
    ("steamcommunity.com", "/linkfilter", ("url", "u"), "Steam"),
    ("linkedin.com", "/safety/go", ("url",), "LinkedIn"),
    ("linkedin.com", "/redir", ("url",), "LinkedIn"),
    ("slack-redir.net", "/link", ("url",), "Slack"),
    ("disq.us", "/url", ("url",), "Disqus"),
    ("duckduckgo.com", "/l/", ("uddg",), "DuckDuckGo"),
    ("safelinks.protection.outlook.com", "/", ("url",), "Microsoft Safe Links"),
    ("teams.cdn.office.net", "/evergreen-assets/safelinks", ("url",), "Microsoft Safe Links"),
    ("linkprotect.cudasvc.com", "/url", ("a",), "Barracuda"),
    ("urldefense.com", "/v1/url", ("u",), "Proofpoint"),
    ("urldefense.proofpoint.com", "/v1/url", ("u",), "Proofpoint"),
)
#: Names under which any site hands on an address
_TARGET = frozenset((
    "url u uri link href to target dest destination redirect redirect_to redirect_uri redirect_url "
    "redirecturl redirecturi return return_to return_url returnurl returnto next continue goto go out q "
    "rurl ru forward location service").split())
#: characters nobody sees: a target that has one is not what it looks like
_HIDDEN = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069]")
_ADDRESS = re.compile(r"https?://[^\s/?#]", re.IGNORECASE)
_V3 = re.compile(r"/v3/__(.{1,4000}?)__;([\w=-]{0,2000})!", re.ASCII)
_V3_RUNS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_GOOGLE = re.compile(r"(?:www\.)?google\.(?:com|[a-z]{2}|com?\.[a-z]{2})")


def _b64(s: str) -> str:
    try:
        return base64.urlsafe_b64decode(s.rstrip("=") + "=" * (-len(s.rstrip("=")) % 4)).decode("utf-8")
    except (ValueError, binascii.Error):
        return ""


def _proofpoint(rest: str, pairs: list[tuple[str, str]]) -> str:
    """Versions 2 and 3 of the link protection of Proofpoint, after its own published decoder."""
    if rest.startswith("/v2/url"):
        u = next((v for n, v in pairs if n == "u"), "")
        return unquote(u.translate({ord("-"): "%", ord("_"): "/"}), errors="replace")
    m = _V3.match(rest)
    if m is None:
        return ""
    chars, at = _b64(m[2]), 0

    def put(x: re.Match[str]) -> str:       # * is one character, **X a run of them
        nonlocal at
        n = _V3_RUNS.index(x[1]) + 2 if x[1] else 1
        at += n
        return chars[at - n:at]

    return re.sub(r"^(https?:/)(?!/)", r"\1/", re.sub(r"\*(?:\*([\w-]))?", put, m[1], flags=re.ASCII))


def _inside(url: str) -> tuple[str, str] | None:
    """(service, or "" for a parameter of any site; address inside) of one layer."""
    host, p = host_of(url), urlsplit(url)
    pairs = _pairs(p.query)
    rest = url.partition("://")[2].partition("/")[2]
    if _on(host, ("urldefense.com", "urldefense.proofpoint.com", "urldefense.us")) \
            and (found := _proofpoint(f"/{rest}", pairs)):
        return "Proofpoint", found
    if _GOOGLE.fullmatch(host) and (m := re.match(r"amp/(s/)?([^/]{1,253}\..*)", rest)):
        return "Google AMP", f"http{'s' if m[1] else ''}://{m[2]}"
    if is_subdomain(host, "cdn.ampproject.org") and (m := re.match(r"[a-z]/(s/)?([^/]{1,253}\..*)", rest)):
        return "Google AMP", f"http{'s' if m[1] else ''}://{m[2]}"
    if is_subdomain(host, "bing.com") and p.path == "/ck/a":
        return next((("Bing", _b64(v[2:])) for n, v in pairs if n == "u" and v.startswith("a1")), None)
    if is_subdomain(host, "secure-web.cisco.com") and (
            m := re.search(r"/(https?%3A%2F%2F[^/?#]*)", p.path, re.IGNORECASE)):
        return "Cisco", unquote(m[1], errors="replace")
    for site, start, names, service in _WRAPPERS:
        if (_GOOGLE.fullmatch(host) if site == "google.*" else is_subdomain(host, site)) \
                and p.path.startswith(start):
            for name in names:
                if v := next((v for n, v in pairs if n == name), ""):
                    return service, v
    return next((("", v) for n, v in pairs if n.lower() in _TARGET and _ADDRESS.match(
        unquote(v) if "%3a" in v[:12].lower() else v)), None)


def unwrap(url: str) -> tuple[str, list[str], bool]:
    """(innermost address, the services on the way, there are more layers than are read)."""
    way: list[str] = []
    while found := _inside(url):
        service, inner = found
        if "%3a" in inner[:12].lower():             # escaped twice
            inner = unquote(inner, errors="replace")
        if not _ADDRESS.match(inner) or len(inner) > 4096 or _HIDDEN.search(inner):
            break
        if len(way) == MAX_DEPTH:
            return url, way, True
        try:
            normalize("url", inner)
        except InvalidEntity:
            break
        way.append(service or host_of(url))
        url = inner
    return url, way, False


# ---------------------------------------------------------------- tracking and sharing
#: (names, person: it can point to the one who shared the link or got it, only on these sites)
_PARTS: tuple[tuple[str, bool, tuple[str, ...]], ...] = (
    (r"igsh(?:id)?", True, ()),                                     # Instagram, from the share button
    (r"si", True, ("youtube.com", "youtu.be", "spotify.com", "soundcloud.com")),
    (r"t", True, _X),                                               # made for each share
    (r"share_id|rdt", True, ("reddit.com",)),
    (r"_r|_t|u_code|sec_u(?:ser_)?id|share_(?:item|link|app)_id|sender_device|tt_from|ug_btm|web_id",
     True, ("tiktok.com",)),
    (r"xmt|slof", True, ("threads.net", "threads.com")),
    (r"rcm|lipi|midToken|midSig|trkEmail|otpToken|eid", True, ("linkedin.com",)),
    (r"ouid", True, ("google.com",)),                               # the owner of a document
    (r"sharer?_?(?:id|user|token)|shared_?by|invited_?by|referrer_?id|ref_?user", True, ()),
    (r"data", True, ("safelinks.protection.outlook.com", "teams.cdn.office.net")),  # address of the recipient
    (r"r|m", True, ("urldefense.proofpoint.com", "urldefense.com")),
    (r"mc_eid|mkt_tok|_hsenc|_kx|vero_id|oly_(?:enc|anon)_id|ck_subscriber_id|email_?id|subscriber_?id"
     r"|recipient_?id", True, ()),                                  # newsletters: the reader
    (r"s|ref_src|ref_url|cn|cxt", False, _X),
    (r"(?:fb|g|dc|gb|wb|ms|y|tw|tt|li_|mscl|srsl|ig|rdt_)?(?:clid|braid|clkid)|li_fat_id|sc_?cid|epik|_ga|_gl",
     False, ()),
    (r"utm_[a-z_]{1,20}|mibextid|mc_cid|_hsmi|__hs(?:tc|sc|fp)|_branch_match_id|ref|ref_|refsrc|trk|trackingid"
     r"|aff(?:iliate)?_?(?:id)?|spm|scm|ncid|cmpid|campaign_?id|at_(?:medium|campaign)|cvid|pk_\w{1,20}"
     r"|mtm_\w{1,20}|wt_\w{1,20}|gad_source|feature|usp|ved|usg|sca_esv|smid", False, ()),
)
_NAMES = tuple((re.compile(rx, re.ASCII | re.IGNORECASE), person, sites) for rx, person, sites in _PARTS)


def parts(url: str) -> list[dict[str, Any]]:
    """Known names of parameters that are there for counting and sharing: ``{name, person?}``. No values."""
    host = host_of(url)
    out: dict[str, dict[str, Any]] = {}
    for name, _ in _pairs(urlsplit(url).query):
        for rx, person, sites in _NAMES:
            if rx.fullmatch(name) and (not sites or _on(host, sites)):
                out.setdefault(name.lower(), {"name": name, **({"person": True} if person else {})})
                break
    return list(out.values())[:30]


def read(url: str, now: float) -> dict[str, Any]:
    """``times`` and ``parts`` of an address, without empty ones."""
    return {k: v for k, v in (("times", times(url, now)), ("parts", parts(url))) if v}


class LinkInfo(Module):
    name = "media.link_info"
    title = "What a link says by itself"
    title_ko = "링크 자체에 담긴 정보"
    description = ("Reads from the text of a link when a post or account was made, the address inside a "
                   "redirect, and parts for tracking and sharing. Nothing is opened.")
    description_ko = ("링크 글자만 보고 게시물이나 계정을 만든 때, 다른 링크 안에 든 실제 주소, 추적·공유용 "
                      "표시를 읽어요. 링크는 열지 않아요.")
    category = "media"
    input_types = frozenset({"url"})
    output_types = frozenset({"url"})
    level = "passive"
    hosts = ()
    timeout = 10.0
    catalog_refs = ()
    volatile_attrs = ("*",)

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n, now = self.name, time.time()
        got = read(entity.value, now)
        target, way, more = unwrap(entity.value)
        found = [got]
        item = None
        if way:
            got["leads_through"] = way
            kind = secret_kind(target)
            inner = {} if kind else read(target, now)
            shown = public_part(normalize("url", target)) if kind else mask_sensitive(target)
            item = mk("url", shown, n, link_info=inner or None)
            if item is not None and item.id != entity.id:
                found.append(inner)
                yield say("link_target", host=host_of(item.value))
            else:
                item = None
            if kind:
                yield say("link_secret", warning=True, kind=SECRETS[kind][0])
            if more:
                yield say("link_deep", warning=True)
        if len(found) == 1 and not got:
            yield say("link_nothing")
            return
        for info in found:
            for entry in reversed(info.get("times", [])[-3:]):      # the last number is the most exact one
                when = entry["time"].replace("T", " ").replace("Z", " UTC")
                yield say(f"link_time_{entry['kind']}", time=when)
        names = [(p["name"], p.get("person")) for info in found for p in info.get("parts", [])]
        for code, person in (("link_sharer", True), ("link_tracking", None)):
            if some := dict.fromkeys(name for name, who in names if who is person):
                yield say(code, names=", ".join(list(some)[:8]))
        if got and (upd := mk("url", entity.value, n, link_info=got)):
            yield upd
        if item is not None:
            yield item
            yield rel(entity, item, "links_to", n, via="link")
