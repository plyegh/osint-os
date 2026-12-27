"""media.email_file — headers, route and attachments of a saved e-mail (``.eml``), offline.

Everything in a message is written by its sender except what the recipient's own servers put on top.
So the report separates the two: ``Received`` lines are read from the top down to the first trusted
hop, and every header below it is marked ``forgeable``. The trusted hop is the first one that took the
message from another machine, or, with the setting ``trusted_hosts`` (names of the recipient's mail
servers), the last of the unbroken run of those servers from the top.

SPF, DKIM and DMARC results are those the receiving server *recorded*; nothing is checked again and
no DNS query is made. Attachments are never opened, run or saved: name, declared type, size and
SHA-256 only. The parser is ``email`` from the standard library with limits on size, parts, headers and
nesting, in a child process that is killed when it takes too long. The header block is stored as
evidence; the message itself stays in the analyst's file.
"""

from __future__ import annotations

import asyncio
import hashlib
import html
import ipaddress
import json
import re
import resource
import sys
from collections import Counter
from collections.abc import AsyncIterator
from datetime import UTC
from email import policy
from email.errors import InvalidHeaderDefect, MessageError
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlsplit

from ...core.detect import file_extension, known_tld, mask_all
from ...core.entities import Entity, Finding, InvalidEntity, normalize
from ...core.module import Context, Module, ModuleError
from ...core.sandbox import run_worker
from ._common import clip, dedupe, info, is_subdomain, mk, opt, rel, warn
from ._files import input_path, read_all, safe_suffix
from ._textscan import TYPES, Left, findings, left_out, look

MAX_BYTES = 25 * 1024**2
MAX_PARTS = 200
MAX_DEPTH = 20
MAX_HEADERS = 5000          # all parts together
MAX_HEADER = 16_384         # characters of one header that are read
MAX_MIME_HEADER = 2048      # Content-*: the parser needs quadratic time and reads them again and again
PARSE_TIMEOUT = 45.0
PARSE_MEMORY = 2 * 1024**3
MAX_LINE_CHECKS = 20_000_000    # lines x open boundaries: the work of the parser
MAX_HOPS = 50
MAX_AUTH = 50
MAX_ADDRESSES = 1000        # of one header
MAX_BODY = 4_000_000
MAX_LINKS = 2000            # of one HTML part
MAX_SIGNS = 20              # links that name another site
MAX_HEAD = 1_000_000        # bytes of the header block that are kept as evidence
EXCERPT = 2000

_COMMENT = re.compile(r"\([^()]{0,2000}\)")
_FROM = re.compile(r"^\s{0,20}from\s{1,20}(\S{1,255})", re.IGNORECASE)
_BY = re.compile(r"(?:^|\s)by\s{1,20}(\S{1,255})", re.IGNORECASE)
_WITH = re.compile(r"\swith\s{1,20}(\S{1,40})", re.IGNORECASE)
_BRACKET_IP = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]{3,45})\]", re.IGNORECASE)
_PLAIN_IP = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])")
_RESULT = re.compile(r"\b(spf|dkim|dmarc|arc)\s{0,3}=\s{0,3}([a-z]{2,12})", re.IGNORECASE)
_TAG = re.compile(r"<[^<>]{0,4000}>")
_ANCHOR = re.compile(r"<a\b[^<>]{0,4000}>", re.IGNORECASE)
_ANCHOR_HREF = re.compile(r"(?<![\w-])href\s{0,5}=\s{0,5}[\"']?\s{0,5}(https?://[^\s\"'<>]{3,2000})",
                          re.IGNORECASE)
_HOST = re.compile(r"(?<![\w.-])((?:[\w-]{1,63}\.){1,6}[^\W\d_]{2,24})(?![\w-])")
_HREF = re.compile(r"\bhref\s{0,5}=\s{0,5}[\"']?(https?://[^\s\"'<>]{3,2000})", re.IGNORECASE)
_ADDR = re.compile(r"[\w.+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,6}")
_ANGLED = re.compile(r"<([^<>\s]{3,320})>")
_HIDDEN = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
_DOUBLE_EXT = re.compile(r"\.(?:pdf|docx?|xlsx?|pptx?|hwpx?|txt|jpe?g|png|gif|zip)\s{0,200}\.[a-z0-9]{1,5}$",
                         re.IGNORECASE)
_PROGRAM = re.compile(r"\.(?:exe|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|msi|jar|iso|img|vhdx?|"
                      r"apk|chm|cpl|dll|url)$", re.IGNORECASE)
_SECOND_LEVEL = frozenset("co com or go ac ne re pe net org gov edu mil gob".split())
_BASIC = ("From", "Sender", "To", "Cc", "Reply-To", "Return-Path", "Subject", "Date", "Message-ID",
          "X-Mailer", "User-Agent", "X-Originating-IP")
_ADDRESS_HEADERS = ("From", "Sender", "Reply-To", "Return-Path", "To", "Cc")
_AUTH = ("authentication-results", "arc-authentication-results", "received-spf")


#: what the parser raises on a damaged message; HeaderParseError is no ValueError
_BROKEN = (RecursionError, ValueError, LookupError, AttributeError, TypeError, MessageError)


class _TooMuch(ValueError):
    pass


def parse_message(data: bytes) -> EmailMessage:
    """``BytesParser`` that gives up on bombs. Raises ModuleError(bad_input)."""
    lines = data.count(b"\n") + data.count(b"\r")
    levels = min(MAX_PARTS, data.lower().count(b"boundary"))
    if lines * (levels + 1) > MAX_LINE_CHECKS:
        raise ModuleError("the message has too many lines and parts to read safely", code="bad_input")
    count = {"parts": 0, "headers": 0}
    cut: list[str] = []
    left: Left = Counter()

    class Limited(EmailMessage):
        def __init__(self, policy: Any = None) -> None:
            super().__init__(policy)
            count["parts"] += 1
            if count["parts"] > MAX_PARTS:
                raise _TooMuch(f"more than {MAX_PARTS} parts")

        def set_raw(self, name: str, value: str) -> None:
            count["headers"] += 1
            if count["headers"] > MAX_HEADERS:
                raise _TooMuch(f"more than {MAX_HEADERS} header lines")
            limit = MAX_MIME_HEADER if name.lower().startswith("content-") else MAX_HEADER
            if len(value) > limit == MAX_MIME_HEADER:
                cut.append(name)
            short = value[:limit]
            if len(value) > limit:
                if name.lower() in ("to", "cc"):        # half an address would be a wrong one
                    short = short.rpartition(",")[0] or short
                left["header_chars"] += len(value) - len(short)
            super().set_raw(name, short)   # type: ignore[misc]

    try:
        msg = BytesParser(Limited, policy=policy.default.clone(message_factory=Limited)).parsebytes(data)
        msg.cut_headers = cut                       # type: ignore[attr-defined]
        msg.left = left                             # type: ignore[attr-defined]
        return msg
    except _TooMuch as e:
        raise ModuleError(f"the message was not read: {e}", code="bad_input") from e
    except _BROKEN as e:
        raise ModuleError(f"the message cannot be parsed ({type(e).__name__})", code="bad_input") from e


def _clean(raw: str) -> str:
    """Raw header text: unfolded, undecodable bytes replaced."""
    return " ".join(raw.encode("utf-8", "surrogateescape").decode("utf-8", "replace").split())


def _decoded(name: str, raw: str) -> str:
    """Header with RFC 2047 words decoded, or as it stands when the library cannot read it."""
    text = _clean(raw)
    try:
        text = str(policy.default.header_factory(name, text))
    except _BROKEN:
        pass
    return _HIDDEN.sub("", text)


def _unquoted(text: str) -> str:
    """``text`` without its quoted strings and comments; a quote or bracket that never closes is text."""
    out: list[str] = []
    i = 0
    dead: set[str] = set()                  # openers without an end
    while i < len(text):
        c = text[i]
        if c not in '"(' or c in dead:
            out.append(c)
            i += 1
            continue
        depth, j = 1, i + 1
        while j < len(text) and depth:
            if text[j] == "\\":
                j += 1
            elif c == "(" and text[j] == "(":
                depth += 1
            elif text[j] == ('"' if c == '"' else ")"):
                depth -= 1
            j += 1
        if depth:
            dead.add(c)
            continue
        out.append(" ")
        i = j
    return "".join(out)


def _email(value: str) -> str | None:
    try:
        return normalize("email", value)
    except InvalidEntity:
        return None


def read_addresses(name: str, raw: str) -> tuple[str, list[str], bool]:
    """(header as shown, its addresses, readable by the rules). A display name can hold a decoy, so
    when the header breaks the rules only the last ``<...>`` outside quotes counts."""
    text = _clean(raw)
    try:
        header = policy.default.header_factory("To", text)      # Return-Path has the same form
        broken = any(isinstance(d, InvalidHeaderDefect) for d in header.defects)
        found = [a.addr_spec for a in header.addresses]
    except _BROKEN:
        broken, found = True, []
    if broken and text not in ("", "<>"):
        bare = _unquoted(text)
        found = _ANGLED.findall(bare) or _ANGLED.findall(text)[-1:] or _ADDR.findall(bare)
        if name not in ("To", "Cc"):
            found = found[-1:]
    # shown as it stands: the rules drop comments and re-write names
    return _decoded("Subject", text), dedupe(e for a in found if (e := _email(a))), not broken


def _ip(text: str) -> str | None:
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def parse_received(raw: str) -> dict[str, Any]:
    text = _clean(raw)
    route, _, stamp = text.rpartition(";")
    route = route or text
    bare = _COMMENT.sub(" ", route)
    sender, by = _FROM.search(bare), _BY.search(bare)
    hop: dict[str, Any] = {"from": sender[1] if sender else None,
                           "by": by[1].rstrip(";,").lower() if by else None}
    if sender:
        # the server writes the address it saw in the comment; the name outside is the client's claim
        head = _BY.split(route, maxsplit=1)[0] if not _COMMENT.search(route) else route
        seen = " ".join(_COMMENT.findall(head)[:1])
        ips = (_ip(m) for rx, t in ((_BRACKET_IP, seen), (_PLAIN_IP, seen), (_BRACKET_IP, sender[1]))
               for m in rx.findall(t))
        hop["ip"] = next((i for i in ips if i), None)
    if proto := _WITH.search(bare):
        hop["with"] = proto[1]
    try:
        when = parsedate_to_datetime(_COMMENT.sub(" ", stamp).strip())
        hop["time"] = when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if when.tzinfo else None
    except (ValueError, TypeError, IndexError, OverflowError):
        hop["time"] = None
    return {k: v for k, v in hop.items() if v}


def trusted_hop(hops: list[dict[str, Any]], trusted_hosts: list[str]) -> int:
    """Index of the last hop to believe, -1 when there is none."""
    if trusted_hosts:
        last = -1
        for i, hop in enumerate(hops):
            if not any(is_subdomain(hop.get("by", ""), h) or hop.get("by") == h for h in trusted_hosts):
                break
            last = i
        return last
    return next((i for i, hop in enumerate(hops) if "from" in hop), -1)


def read_headers(msg: EmailMessage, trusted_hosts: list[str], left: Left) -> dict[str, Any]:
    raw = [(str(k), str(v)) for k, v in msg.raw_items()]
    where = [i for i, (k, _) in enumerate(raw) if k.lower() == "received"]
    left["hops"] += max(0, len(where) - MAX_HOPS)
    where = where[:MAX_HOPS]
    hops = [parse_received(raw[i][1]) for i in where]
    last = trusted_hop(hops, trusted_hosts)
    line = where[last] if last >= 0 else -1     # headers after this one can be forged
    receiver = hops[last].get("by", "") if last >= 0 else ""
    for i, hop in enumerate(hops):
        hop["forgeable"] = i > last
    auth: list[dict[str, Any]] = []
    dkim: list[dict[str, Any]] = []
    for i, (name, value) in enumerate(raw):
        low = name.lower()
        if low in _AUTH and len(auth) >= MAX_AUTH or low == "dkim-signature" and len(dkim) >= MAX_AUTH:
            left["auth"] += 1
        elif low in _AUTH:
            text = _COMMENT.sub(" ", _clean(value))
            if low == "received-spf":
                server, results = "", {"spf": (text.split() or ["none"])[0].lower()[:20]}
            else:
                pieces = [p.strip() for p in text.split(";")]
                if low.startswith("arc-"):
                    pieces = pieces[1:]
                server = (pieces[0].split() or [""])[0].lower() if pieces else ""
                results = {}
                for m in _RESULT.finditer(text):
                    results.setdefault(m[1].lower(), m[2].lower())
            entry = {"header": name, "server": clip(server, 255) or None, "results": results,
                     "forgeable": i > line}
            if server and server == receiver:
                entry["same_server_as_trusted_hop"] = True
            auth.append({k: v for k, v in entry.items() if v is not None})
        elif low == "dkim-signature":
            tags = dict(p.strip().split("=", 1) for p in _clean(value).split(";") if "=" in p)
            dkim.append({"domain": clip(tags.get("d", "").strip(), 255),
                         "selector": clip(tags.get("s", "").strip(), 255), "forgeable": i > line})
    basic: dict[str, str] = {}
    addresses: dict[str, list[str]] = {}
    signs: list[dict[str, Any]] = []
    for name, value in raw:
        key = next((b for b in _BASIC if b.lower() == name.lower()), None)
        if not key or key in basic:
            continue
        if key in _ADDRESS_HEADERS:
            shown, found, good = read_addresses(key, value)
            left["header"] += max(0, len(found) - MAX_ADDRESSES)
            addresses[key] = found[:MAX_ADDRESSES]
            basic[key] = clip(shown, 1000)
            if key == "From":
                signs = _from_signs(addresses[key], _decoded("Subject", value), good)
        else:
            basic[key] = clip(_decoded(key, value), 1000)
    names = [k.lower() for k, _ in raw]
    repeated = [b for b in ("From", "Subject", "Date", "To") if names.count(b.lower()) > 1]
    signs = signs or ([] if addresses.get("From") else [_sign("from_missing")])
    signs += _reply_signs(addresses) + _auth_signs(auth)
    if repeated:
        signs.append(_sign("repeated_header", ", ".join(repeated)))
    return {"headers": basic, "addresses": addresses, "hops": hops, "auth": auth, "dkim": dkim,
            "signs": signs}


# What looks wrong with a message: code -> words of the run log. ``core/findings.py`` holds the words
# of the key findings.
_SIGNS = {
    "from_missing": "no readable From address",
    "from_many": "more than one From address",
    "from_malformed": "the From header breaks the rules; mail programs may show another sender",
    "from_decoy": "the From name shows {shown} but the address is {real}",
    "reply_to": "Reply-To {shown} is not the From address {real}",
    "return_path": "Return-Path domain {shown} is not the From domain {real} (normal for newsletters)",
    "auth_failed": "the receiving server recorded {shown}",
    "repeated_header": "repeated header: {shown}",
    "long_header": "{shown} is far too long and was cut; parts of the message may be missing here",
    "link_text": "a link shows {shown} but leads to {real}",
}


def _sign(code: str, shown: str = "", real: str = "", *, weak: bool = False) -> dict[str, Any]:
    """``weak``: common in honest mail; worth a line only beside other signs."""
    out = {"code": code, "shown": clip(shown, 300), "real": clip(real, 300)}
    return {k: v for k, v in out.items() if v} | ({"weak": True} if weak else {})


def _from_signs(sender: list[str], text: str, readable: bool) -> list[dict[str, Any]]:
    if not sender:
        return [_sign("from_missing")]
    out = [_sign("from_many")] if len(sender) > 1 else []
    text = text.lower()
    for a in sender:
        text = re.sub(rf"(?<![\w.+-]){re.escape(a)}(?![\w-]|\.\w)", " ", text)
    decoy = next(iter(_ADDR.findall(text)), None)
    if decoy:
        out.append(_sign("from_decoy", decoy, sender[0]))
    if not readable:
        out.append(_sign("from_malformed", weak=True))
    return out


def _site(host: str) -> str:
    """Rough registrable name: enough to tell shop.co.kr from evil.co.kr."""
    labels = host.lower().rstrip(".").split(".")
    second = len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL
    return ".".join(labels[-3 if second else -2:])


def _reply_signs(addresses: dict[str, list[str]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    sender = addresses.get("From") or []
    if not sender:
        return out
    first, domain = sender[0], sender[0].rpartition("@")[2]
    reply = addresses.get("Reply-To") or []
    if reply and first not in reply:
        other = _site(reply[0].rpartition("@")[2]) != _site(domain)
        out.append(_sign("reply_to", reply[0], first, weak=not other))
    back = addresses.get("Return-Path") or []
    path = back[0].rpartition("@")[2] if back else ""
    if path and domain != path and not is_subdomain(domain, path) and not is_subdomain(path, domain):
        out.append(_sign("return_path", path, domain, weak=True))
    return out


def _auth_signs(auth: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Failures count wherever they are recorded: nobody forges a "fail". A server that notes a failed
    SPF or DKIM next to a passed DMARC saw forwarded mail."""
    results = [a for a in auth if a["header"].lower() == "authentication-results"]
    forwarded = [a for a in results
                 if a["results"].get("dmarc") == "pass" and "fail" in a["results"].values()]
    if not forwarded:
        results += [a for a in auth if a["header"].lower() == "received-spf"]
    failed = dedupe(f"{k}=fail" for a in results if a not in forwarded
                    for k in ("dmarc", "spf", "dkim") if a["results"].get(k) == "fail")
    return [_sign("auth_failed", ", ".join(sorted(failed)))] if failed else []


def link_signs(source: str) -> list[dict[str, Any]]:
    """Links of an HTML part whose text names another site than the one they open."""
    source = source[:MAX_BODY]
    low = source.lower()
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for m in _ANCHOR.finditer(source):
        href = _ANCHOR_HREF.search(html.unescape(m[0]))
        if not href:
            continue
        end = low.find("</a", m.end(), m.end() + 3000)
        text = html.unescape(_TAG.sub("", source[m.end():end if end >= 0 else m.end() + 500])).strip()
        named = _HOST.search(_HIDDEN.sub("", text))
        try:
            target = urlsplit(href[1]).hostname or ""
        except ValueError:
            continue
        if named and target and known_tld(named[1]) and not file_extension(named[1]) \
                and _site(named[1]) != _site(target):
            out.setdefault((named[1].lower(), target), _sign("link_text", named[1].lower(), target))
    return list(out.values())


def html_text(source: str, left: Left | None = None) -> str:
    """Visible text and link targets of an HTML part. Nothing is rendered or loaded."""
    source = source[:MAX_BODY]
    links = dedupe(html.unescape(m[1]) for m in _HREF.finditer(source))
    if left is not None:
        left["url"] += max(0, len(links) - MAX_LINKS)
    links = links[:MAX_LINKS]
    low = source.lower()
    kept, pos = [], 0
    while True:
        starts = [i for i in (low.find("<style", pos), low.find("<script", pos)) if i >= 0] \
            if len(kept) < 100 else []
        if not starts:
            kept.append(source[pos:])
            break
        kept.append(source[pos:min(starts)])
        ends = [i for i in (low.find("</style", min(starts)), low.find("</script", min(starts))) if i >= 0]
        if not ends:
            break
        pos = min(ends)
    return html.unescape(_TAG.sub(" ", "".join(kept))) + "\n" + "\n".join(links)


def _payload(part: EmailMessage) -> bytes | None:
    """None: it cannot be decoded."""
    try:
        data = part.get_payload(decode=True)
    except _BROKEN:
        return None
    return data if isinstance(data, bytes) else None


def read_parts(msg: EmailMessage, left: Left) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    """(text of the body, list of attachments, signs in its links)."""
    plain: list[str] = []
    rich: list[str] = []
    files: list[dict[str, Any]] = []
    stack: list[tuple[EmailMessage, int]] = [(msg, 0)]
    while stack:
        part, depth = stack.pop()
        if depth > MAX_DEPTH:
            raise ModuleError(f"parts nested more than {MAX_DEPTH} deep; not read", code="bad_input")
        try:
            ctype, disposition = part.get_content_type(), part.get_content_disposition()
            name, charset = part.get_filename(), part.get_content_charset() or "utf-8"
        except _BROKEN:
            ctype, disposition, name, charset = "unreadable header", None, None, "utf-8"
        attached = ctype == "message/rfc822"
        if part.is_multipart() and not attached:
            stack.extend((p, depth + 1) for p in reversed(part.get_payload()))
            continue
        if ctype in ("text/plain", "text/html") and not name and disposition != "attachment":
            data = _payload(part) or b""
            try:
                text = data.decode(charset, "replace")
            except (LookupError, ValueError):
                text = data.decode("utf-8", "replace")
            left["body_chars"] += max(0, len(text) - MAX_BODY)
            text = text[:MAX_BODY]
            (plain if ctype == "text/plain" else rich).append(text)
            continue
        raw = str(name or "")
        shown = clip(_HIDDEN.sub("", raw), 255)
        entry: dict[str, Any] = {"name": shown or None, "type": clip(ctype, 100)}
        if attached:
            entry["note"] = "attached message; save it on its own to read it"
        elif (data := _payload(part)) is None:
            entry["note"] = "damaged; its content could not be read"
        else:
            entry |= {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        flags = [text for text, hit in (
            ("hidden characters in the name", _HIDDEN.search(raw)),
            ("double extension", _DOUBLE_EXT.search(shown)),
            ("can run code when opened", _PROGRAM.search(shown))) if hit]
        if flags:
            entry["flags"] = flags
        files.append({k: v for k, v in entry.items() if v is not None})
    body = "\n".join(plain) + "\n" + "\n".join(html_text(h, left) for h in rich)
    left["body_chars"] += max(0, len(body) - MAX_BODY)
    signs = list({(x["shown"], x["real"]): x for h in rich for x in link_signs(h)}.values())
    left["links"] += max(0, len(signs) - MAX_SIGNS)
    return body[:MAX_BODY], files, signs[:MAX_SIGNS]


def analyse(data: bytes, trusted_hosts: list[str]) -> dict[str, Any]:
    msg = parse_message(data)
    left: Left = msg.left                           # type: ignore[attr-defined]
    out = read_headers(msg, trusted_hosts, left)
    out["body"], out["attachments"], links = read_parts(msg, left)
    out["left"] = dict(left)
    out["signs"] += links
    if cut := dedupe(msg.cut_headers):              # type: ignore[attr-defined]
        out["signs"].append(_sign("long_header", ", ".join(cut[:5])))
    out["suspicious"] = [_SIGNS[x["code"]].format(shown=x.get("shown", ""), real=x.get("real", ""))
                         for x in out["signs"]]
    return mask_all(out)                            # the header block kept as evidence is not masked


def worker(args: list[str]) -> None:
    """Child process: the message on stdin, the result of ``analyse`` as JSON on stdout."""
    for limit, value in ((resource.RLIMIT_AS, PARSE_MEMORY), (resource.RLIMIT_CPU, int(PARSE_TIMEOUT) + 10),
                         (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 0)):
        resource.setrlimit(limit, (value, value))
    try:
        out: dict[str, Any] = {"result": analyse(sys.stdin.buffer.read(), json.loads(args[0]))}
    except ModuleError as e:
        out = {"error": str(e), "code": e.code}
    except MemoryError:
        raise
    except Exception as e:  # noqa: BLE001 - untrusted file: the reason goes to the user, the process ends
        out = {"error": f"the message cannot be parsed ({type(e).__name__})", "code": "bad_input"}
    json.dump(out, sys.stdout)


async def analyse_apart(data: bytes, trusted_hosts: list[str]) -> dict[str, Any]:
    """``analyse`` in a child process: a thread could not be stopped when it takes too long."""
    res = await run_worker(__name__, [json.dumps(trusted_hosts)], stdin=data, timeout=PARSE_TIMEOUT)
    if res.timed_out:
        raise ModuleError(f"the message took longer than {PARSE_TIMEOUT:g}s to read; it may be built to "
                          "block mail programs", code="timeout")
    try:
        out = json.loads(res.stdout) if res.returncode == 0 else {}
    except ValueError:
        out = {}
    if "error" in out:
        raise ModuleError(out["error"], code=out["code"])
    if "result" not in out:
        raise ModuleError("the message cannot be read within the memory and time limits", code="bad_input")
    return out["result"]


class EmailFile(Module):
    name = "media.email_file"
    title = "E-mail file (.eml)"
    title_ko = "이메일 파일(.eml) 분석"
    description = (
        "Reads a saved e-mail offline: route, recorded SPF/DKIM/DMARC results, address mismatches, "
        "attachment names and hashes. Headers a sender could forge are marked. Attachments are not opened."
    )
    description_ko = (
        "저장한 이메일을 오프라인으로 읽어 전달 경로, 기록된 SPF/DKIM/DMARC 결과, 주소 불일치, 첨부 파일 "
        "이름과 해시를 보여 줍니다. 발신자가 위조할 수 있는 헤더를 표시하며 첨부 파일은 열지 않아요."
    )
    category = "media"
    input_types = frozenset({"file"})
    output_types = TYPES | {"hash"}
    level = "passive"
    hosts = ()
    timeout = 60.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        path, _ = input_path(entity, 4 * 1024**3)
        suffix = safe_suffix(path)
        if suffix != ".eml":
            yield info("Outlook .msg files are not read; save the message as .eml" if suffix == ".msg"
                       else "not an .eml file; nothing to read")
            return
        data = await asyncio.to_thread(read_all, path, MAX_BYTES)
        hosts = opt(ctx, n, "trusted_hosts", [])
        hosts = [h.lower().strip(". ") for h in hosts if isinstance(h, str) and h.strip(". ")] \
            if isinstance(hosts, list) else []
        r = await analyse_apart(data, hosts)
        if not r["headers"] and not r["hops"]:
            raise ModuleError("no e-mail headers in this file", code="bad_input")
        end = re.search(rb"\r?\n\r?\n|\r\r", data)
        head = data[:end.start() if end else len(data)]
        clues = await look(r["body"])
        left = Counter(r["left"]) + clues.left
        left["header_chars"] += max(0, len(head) - MAX_HEAD)
        for note in left_out(left, clues.unread):
            yield note
        ev = await ctx.save_evidence(head[:MAX_HEAD],
                                     content_type="text/plain", note=f"{n}: header block",
                                     entity_ids=[entity.id])
        yield ev
        for text in r["suspicious"]:
            yield warn(f"e-mail: {clip(text, 300)}")
        flagged = [a for a in r["attachments"] if a.get("flags")]
        if flagged:
            yield warn(f"e-mail: {len(flagged)} attachment(s) with a dangerous name; do not open them")
        upd = mk(entity.type, entity.value, n, evidence=ev.sha256, email={
            "headers": r["headers"], "hops": r["hops"], "auth_recorded": r["auth"],
            "dkim_signatures": r["dkim"], "suspicious": r["suspicious"], "signs": r["signs"],
            "attachments": r["attachments"], "attachment_count": len(r["attachments"]),
            "text": clip(" ".join(r["body"].split()), EXCERPT),
            "note": "SPF, DKIM and DMARC are as recorded by the receiving server, not checked again. "
                    "'forgeable' lines, and all of From, To, Subject and Date, are the sender's claim. "
                    "If your own servers passed the message on, name them in the setting trusted_hosts "
                    "of media.email_file.",
        })
        if upd:
            yield upd
        for f in self._addresses(entity, r, ev.sha256):
            yield f
        for a in r["attachments"]:
            h = mk("hash", a.get("sha256"), n, evidence=ev.sha256, algorithm="sha256",
                   attachment=a.get("name"), size=a.get("size"), flags=a.get("flags"))
            if h:
                yield h
                yield rel(h, entity, "derived_from", n, algorithm="sha256")
        for f in findings(entity, clues, n, ev.sha256):
            yield f

    def _addresses(self, entity: Entity, r: dict[str, Any], evidence: str) -> list[Any]:
        out: list[Any] = []
        seen: set[str] = set()

        def add(type_: str, value: str, **attrs: Any) -> None:
            e = mk(type_, value, self.name, evidence=evidence)      # attrs are facts about this mail only
            if e is not None and e.id not in seen:
                seen.add(e.id)
                out.extend((e, rel(entity, e, "mentions", self.name, **attrs)))

        for key in _ADDRESS_HEADERS:
            for address in r["addresses"].get(key, []):
                add("email", address, role=key)
        for hop in r["hops"]:
            if "ip" in hop and ipaddress.ip_address(hop["ip"]).is_global:
                add("ip", hop["ip"], role="Received", forgeable=hop["forgeable"])
        for m in _PLAIN_IP.findall(r["headers"].get("X-Originating-IP", ""))[:1]:
            ip = _ip(m)
            if ip and ipaddress.ip_address(ip).is_global:
                add("ip", ip, role="X-Originating-IP", forgeable=True)
        for sig in r["dkim"]:
            if sig["domain"]:
                add("domain", sig["domain"], role="DKIM-Signature", forgeable=sig["forgeable"])
        return out
