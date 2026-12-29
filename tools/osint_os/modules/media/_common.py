"""Shared helpers for OSINT OS modules (owners: ⑥ ⑦ ⑧).

CANONICAL COPY: ``modules/infra/_common.py``. ``modules/person/_common.py`` and
``modules/media/_common.py`` are byte-identical copies so that one broken category package
cannot take the others down (the registry imports categories independently).
``tests/modules/test_common.py`` fails if the copies drift.

Everything here treats remote data as hostile: bounded sizes, bounded list lengths, no eval,
entity values always go through the ``Entity`` constructor (which normalises and validates).
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ...core import cuts
from ...core.entities import Entity, Evidence, InvalidEntity, LogEvent, Relation
from ...core.kr_numbers import business_number
from ...core.module import BinResult, Context, HttpResponse, ModuleError

MAX_TEXT = 1000  # max length of a free-text attribute we keep
MAX_LIST = 200  # default cap for lists stored inside attrs
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_KR_BUSINESS = re.compile(r"[0-9]{3}-[0-9]{2}-[0-9]{5}")
_SECOND_LEVEL = frozenset("co com or go ac ne re pe net org gov edu mil gob".split())
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-_]")


def clip(value: Any, limit: int = MAX_TEXT) -> str:
    """Stringify, drop control characters and cap the length of an untrusted value."""
    s = _CTRL_RE.sub("", str(value))
    return s if len(s) <= limit else s[:limit] + "…"


def strip_ansi(s: str) -> str:
    return _ANSI_RE.sub("", s)


def mk(type_: str, value: Any, module: str, **attrs: Any) -> Entity | None:
    """Build an Entity or return None if the value does not normalise (hostile/garbage input)."""
    if value is None or isinstance(value, (dict, list)):
        return None
    try:
        e = Entity(type=type_, value=str(value)[:4096], sources=[module])
    except InvalidEntity:
        return None
    e.attrs.update({k: v for k, v in attrs.items() if v is not None and v != "" and v != []})
    return e


def rel(src: Entity, dst: Entity, kind: str, module: str, **attrs: Any) -> Relation:
    return Relation(
        src=src.id,
        dst=dst.id,
        kind=kind,
        source=module,
        attrs={k: v for k, v in attrs.items() if v is not None},
    )


def info(msg: str, code: str = "") -> LogEvent:
    return LogEvent(level="info", message=clip(msg, 500), code=code)


def warn(msg: str, code: str = "", about: tuple[str, ...] = ()) -> LogEvent:
    """``about``: with the code ``partial``, the attributes or kinds of relations that are incomplete."""
    return LogEvent(level="warning", message=clip(msg, 500), code=code, about=about)


def public_net(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """The network of an address or block, or None when it is not public address space: such a value is
    never sent to anyone."""
    from ...core.egress import is_public_ip  # not at the top: slows every start of the CLI
    net = ipaddress.ip_network(value, strict=False)
    mapped = getattr(net[0], "ipv4_mapped", None)
    if mapped is not None:                  # ::ffff:8.8.8.8
        net = ipaddress.ip_network((mapped, max(net.prefixlen - 96, 0)), strict=False)
    return net if is_public_ip(net[0]) and is_public_ip(net[-1]) else None


def not_sent(what: str) -> LogEvent:
    return info(f"{what}: private or reserved, nothing asked", "private_not_sent")


def long_text(entity: Entity, what: str) -> LogEvent | None:
    """A note when a free text is too long for a search term: it is rather a private note than a name,
    and is not sent."""
    if entity.type != "keyword" or (len(entity.value) <= 60 and len(entity.value.split()) <= 6):
        return None
    return info(f"{what}: only names and short terms are looked up (up to 60 characters and 6 words); "
                "nothing was sent", "text_too_long")


def business_note(entity: Entity, what: str, more: str = "") -> LogEvent | None:
    """A note when the input is written like a Korean business registration number: no source that is asked
    here knows such numbers, and a search for it as a name only finds chance hits."""
    if entity.type not in ("organization", "keyword") or not _KR_BUSINESS.fullmatch(entity.value):
        return None
    if business_number(entity.value) is None:
        return info(f"{what}: this is no valid Korean business registration number (the check digit or the "
                    "tax office code is wrong), so it was not looked up", "business_invalid")
    return info(f"{what}: Korean business registration numbers are not known there, so it was not looked "
                f"up{more}", "business_not_asked")


def opt(ctx: Context, module: str, key: str, default: Any) -> Any:
    """Per-module setting: ``ctx.settings["modules"][<module name>][key]`` (falls back to default)."""
    try:
        mods = ctx.settings.get("modules", {}) if isinstance(ctx.settings, Mapping) else {}
        val = mods.get(module, {}).get(key, default) if isinstance(mods, Mapping) else default
    except AttributeError:
        return default
    return val


def opt_int(ctx: Context, module: str, key: str, default: int, lo: int, hi: int) -> int:
    try:
        v = int(opt(ctx, module, key, default))
    except (TypeError, ValueError):
        v = default
    return max(lo, min(hi, v))


@dataclass(slots=True)
class Fetched:
    resp: HttpResponse
    evidence: Evidence
    data: Any = None


def _check_status(resp: HttpResponse, what: str) -> None:
    if resp.status == 429:
        raise ModuleError(f"{what}: rate limited (HTTP 429), try again later", code="rate_limited")
    if resp.status == 403 and str(resp.headers.get("x-ratelimit-remaining", "")).strip() == "0":
        raise ModuleError(f"{what}: rate limited (HTTP 403), try again later", code="rate_limited")
    if resp.status in (401, 403):
        raise ModuleError(f"{what}: access denied (HTTP {resp.status}); an API key may be required",
                          code="needs_key" if resp.status == 401 else "error")
    if not 200 <= resp.status < 300:
        raise ModuleError(f"{what}: unexpected HTTP status {resp.status}")


async def fetch(
    ctx: Context,
    url: str,
    *,
    what: str,
    params: Mapping[str, str] | None = None,
    headers: Mapping[str, str] | None = None,
    max_bytes: int = 5_000_000,
    timeout: float = 30.0,
    not_found_ok: bool = True,
) -> Fetched | None:
    """GET ``url`` through the policy-enforcing client, store the raw body as evidence.

    Returns None on 404 (when ``not_found_ok``); raises ModuleError on other non-2xx codes."""
    resp = await ctx.http.get(url, params=params, headers=headers, max_bytes=max_bytes, timeout=timeout)
    if resp.status == 404 and not_found_ok:
        return None
    _check_status(resp, what)
    ev = await ctx.save_evidence(
        resp.content,
        url=resp.url,
        content_type=str(resp.headers.get("content-type", ""))[:100],
        note=f"{ctx.module}: {what}" + (" (truncated)" if resp.truncated else ""),
    )
    return Fetched(resp=resp, evidence=ev)


def loads(content: bytes, what: str) -> Any:
    """json.loads with friendly errors (also guards against absurd nesting)."""
    try:
        return json.loads(content)
    except (ValueError, RecursionError) as e:
        raise ModuleError(f"{what}: response is not valid JSON") from e


async def fetch_json(ctx: Context, url: str, *, what: str, **kw: Any) -> Fetched | None:
    f = await fetch(ctx, url, what=what, **kw)
    if f is None:
        return None
    if f.resp.truncated:
        raise ModuleError(f"{what}: response exceeded the size limit")
    f.data = loads(f.resp.content, what)
    return f


def as_list(v: Any, cap: int = MAX_LIST, *about: str) -> list[Any]:
    """Return v as a bounded list (non-lists become [])."""
    return first(v, cap, *about) if isinstance(v, list) else []


def first[T](items: Sequence[T], cap: int, *about: str) -> list[T]:
    """The first ``cap`` entries. Leaving some out makes the answer ``partial`` (core/cuts.py): use this and
    ``as_list`` for everything that ends up in the case, never a bare slice. ``about`` names the attributes or
    kinds of relations that come from it: a watch goes on comparing the rest."""
    cuts.note(items, cap, about)
    return list(items[:cap])


def as_dict(v: Any) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def s(v: Any, limit: int = MAX_TEXT) -> str | None:
    """Clip a scalar from JSON into a string attribute; drop non-scalars."""
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, (str, int, float)):
        out = clip(v, limit).strip()
        return out or None
    return None


def dedupe(items: Iterable[str]) -> list[str]:
    seen: dict[str, None] = {}
    for i in items:
        seen.setdefault(i, None)
    return list(seen)


def site_of(host: str) -> str:
    """Rough registrable name: enough to tell shop.co.kr from evil.co.kr."""
    labels = host.lower().rstrip(".").split(".")
    second = len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL
    return ".".join(labels[-3 if second else -2:])


def is_subdomain(name: str, parent: str) -> bool:
    return name == parent or name.endswith("." + parent)


def safe_arg(value: str) -> str:
    """Refuse values that a CLI could interpret as an option (argv-injection guard)."""
    if not value or value.startswith("-") or "\x00" in value or "\n" in value:
        raise ModuleError(f"refusing unsafe command-line value {value[:40]!r}", code="bad_input")
    return value


# ---------------------------------------------------------------- failures of external tools
_OFFLINE_RE = re.compile(
    r"name resolution|NameResolutionError|failed to resolve|could not resolve host|Name or service not known"
    r"|getaddrinfo failed|nodename nor servname|network is unreachable|no route to host|connection refused"
    r"|connection error|connecting failure|failed to establish a new connection",
    re.IGNORECASE,
)
_RATE_RE = re.compile(
    r"\[ ?429 ?\]|HTTP (?:Error )?429|429 (?:Client|Too)|rate.?limit|too many requests", re.IGNORECASE
)
_TIMEOUT_RE = re.compile(r"timed? ?out", re.IGNORECASE)


def tool_error_code(text: str) -> str:
    """Contract error code for what an external tool says about its own failure."""
    if "Unsupported URL" in text:
        return "bad_input"
    for rx, code in ((_RATE_RE, "rate_limited"), (_OFFLINE_RE, "offline"), (_TIMEOUT_RE, "timeout")):
        if rx.search(text):
            return code
    return "error"


def tool_failed(tool: str, res: BinResult, detail: str = "") -> ModuleError:
    """Error for a tool run without a usable result: time-out, exit status or the tool's own words."""
    said = strip_ansi(detail or (res.stderr[-600:] or res.stdout[-600:]).decode("utf-8", "replace")).strip()
    if res.timed_out:
        return ModuleError(f"{tool} timed out without a result", code="timeout")
    msg = f"{tool} failed (exit {res.returncode})" + (f": {clip(said[-300:], 300)}" if said else "")
    return ModuleError(msg, code=tool_error_code(said))


# ---------------------------------------------------------------- DNS lookups
MAX_TXT = 5500          # an answer has at most 64 KB, and the shortest record takes 12 bytes of it


class Lookups:
    """DNS queries of one module run that keep "no such record" apart from "could not ask".

    Calling it returns the records, or None when the lookup failed; ``failed`` lists those, and ``unknown()``
    what they would have given (``about`` of each call)."""

    def __init__(self, ctx: Context) -> None:
        self._ctx = ctx
        self.failed: list[str] = []
        self._about: list[tuple[str, ...]] = []
        self.answered = 0
        self.records = 0
        self.error: ModuleError | None = None

    async def __call__(self, name: str, rdtype: str, cap: int = 50,
                       about: tuple[str, ...] = ()) -> list[str] | None:
        if not self.answered and len(self.failed) >= 2:     # no resolver: do not wait for each time-out
            self._fail(name, rdtype, about)
            return None
        try:
            out = await self._ctx.dns.resolve(name, rdtype)
        except ModuleError as e:
            self._fail(name, rdtype, about)
            self.error = e
            return None
        self.answered += 1
        self.records += len(out)
        return first(out, cap, *about)

    def _fail(self, name: str, rdtype: str, about: tuple[str, ...]) -> None:
        self.failed.append(f"{rdtype} {name}")
        self._about.append(about)

    def unknown(self) -> tuple[str, ...]:
        """() when one of the lookups that failed did not say what it is for: then it can be anything."""
        return tuple(sorted({x for a in self._about for x in a})) if all(self._about) else ()

    def check(self) -> None:
        """Raise when nothing at all could be looked up."""
        if self.error is not None and not self.answered:
            raise self.error


async def find_dmarc(look: Lookups, dom: str, about: tuple[str, ...] = ()
                     ) -> tuple[dict[str, Any] | None, str | None]:
    """(policy, domain that publishes it), walking up to the parent domains, which cover their
    sub-domains. (None, dom) = there is none; (None, None) = a lookup failed, so unknown."""
    labels = dom.split(".")
    start = max(1, len(labels) - 5)
    names = [dom] + [".".join(labels[i:]) for i in range(start, len(labels) - 1)]
    for name in names:
        txts = await look(f"_dmarc.{name}", "TXT", MAX_TXT, about)
        if txts is None:
            return None, None
        rec = next((d for d in (parse_dmarc(txt_join(t)) for t in txts) if d), None)
        if rec:
            return rec, name
    return None, dom


# ---------------------------------------------------------------- DNS TXT / SPF / DMARC parsing
_TXT_CHUNK_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_ESC_RE = re.compile(r"\\(\d{3}|.)")


def txt_join(rdata: str) -> str:
    """dnspython renders TXT as one or more quoted strings; join them and undo escapes."""
    chunks = _TXT_CHUNK_RE.findall(rdata)
    raw = "".join(chunks) if chunks else rdata

    def _unesc(m: re.Match[str]) -> str:
        g = m.group(1)
        if g.isdigit():
            n = int(g)
            return chr(n) if n < 256 else ""
        return g

    return clip(_ESC_RE.sub(_unesc, raw), 4000)


def parse_spf(txt: str) -> dict[str, Any] | None:
    """Parse an SPF record (RFC 7208) into mechanisms; None if it is not SPF."""
    parts = txt.split()
    if not parts or parts[0].lower() != "v=spf1":
        return None
    out: dict[str, Any] = {
        "include": [],
        "ip4": [],
        "ip6": [],
        "a": [],
        "mx": [],
        "redirect": None,
        "all": None,
        "exists": [],
    }
    for term in first(parts[1:], 59):
        q = "+"
        if term[:1] in "+-~?":
            q, term = term[0], term[1:]
        if term.lower().startswith("redirect="):
            out["redirect"] = clip(term.split("=", 1)[1], 255)
            continue
        name, _, val = term.partition(":")
        name = name.lower().split("/", 1)[0]
        if name == "all":
            out["all"] = q
        elif name in ("include", "ip4", "ip6", "exists") and val:
            out[name].append(clip(val, 255))
        elif name in ("a", "mx"):
            out[name].append(clip(val, 255) if val else "")
    return out


def parse_dmarc(txt: str) -> dict[str, Any] | None:
    """Parse a DMARC record (RFC 7489) into its tags; None if it is not DMARC."""
    if not txt.lower().lstrip().startswith("v=dmarc1"):
        return None
    tags: dict[str, Any] = {}
    for part in first(txt.split(";"), 30):
        k, sep, v = part.partition("=")
        if sep:
            tags[k.strip().lower()[:20]] = clip(v.strip(), 500)
    for k in ("rua", "ruf"):
        if k in tags:
            tags[k] = first([clip(x.strip(), 255) for x in str(tags[k]).split(",") if x.strip()], 20)
    return tags


def mailto_addrs(uris: Iterable[str]) -> list[str]:
    out = []
    for u in uris:
        if u.lower().startswith("mailto:"):
            addr = u[7:].split("!", 1)[0]  # strip DMARC size suffix "!10m"
            out.append(addr)
    return out
