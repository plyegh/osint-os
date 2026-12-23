"""media.email_file — headers, route and attachments of a saved e-mail (``.eml``), offline.

Everything in a message is written by its sender except what the recipient's own servers put on top.
So the report separates the two: ``Received`` lines are read from the top down to the first trusted
hop, and every header below it is marked ``forgeable``. The trusted hop is the first one that took the
message from another machine, or, with the setting ``trusted_hosts`` (names of the recipient's mail
servers), the last of the unbroken run of those servers from the top.

SPF, DKIM and DMARC results are those the receiving server *recorded*; nothing is checked again and
no DNS query is made. Attachments are never opened, run or saved: name, declared type, size and
SHA-256 only. The parser is ``email`` from the standard library with limits on size, parts, headers and
nesting. The header block is stored as evidence; the message itself stays in the analyst's file.
"""

from __future__ import annotations

import asyncio
import hashlib
import html
import ipaddress
import re
from collections.abc import AsyncIterator
from datetime import UTC
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import clip, dedupe, info, is_subdomain, mk, opt, rel, warn
from ._files import input_path, read_all, safe_suffix
from ._textscan import TYPES, findings

MAX_BYTES = 25 * 1024**2
MAX_PARTS = 200
MAX_DEPTH = 20
MAX_HEADERS = 5000          # all parts together
MAX_HEADER = 16_384         # characters of one header that are read
MAX_LINE_CHECKS = 20_000_000    # lines x open boundaries: the work of the parser
MAX_HOPS = 50
MAX_ATTACHMENTS = 50
MAX_BODY = 1_000_000
EXCERPT = 2000

_COMMENT = re.compile(r"\([^()]{0,2000}\)")
_FROM = re.compile(r"^\s{0,20}from\s{1,20}(\S{1,255})", re.IGNORECASE)
_BY = re.compile(r"(?:^|\s)by\s{1,20}(\S{1,255})", re.IGNORECASE)
_WITH = re.compile(r"\swith\s{1,20}(\S{1,40})", re.IGNORECASE)
_BRACKET_IP = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]{3,45})\]", re.IGNORECASE)
_PLAIN_IP = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])")
_RESULT = re.compile(r"\b(spf|dkim|dmarc|arc)\s{0,3}=\s{0,3}([a-z]{2,12})", re.IGNORECASE)
_TAG = re.compile(r"<[^<>]{0,4000}>")
_HREF = re.compile(r"\bhref\s{0,5}=\s{0,5}[\"']?(https?://[^\s\"'<>]{3,2000})", re.IGNORECASE)
_ADDR = re.compile(r"[\w.+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,6}")
_HIDDEN = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
_DOUBLE_EXT = re.compile(r"\.(?:pdf|docx?|xlsx?|pptx?|hwpx?|txt|jpe?g|png|gif|zip)\s{0,200}\.[a-z0-9]{1,5}$",
                         re.IGNORECASE)
_PROGRAM = re.compile(r"\.(?:exe|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|msi|jar|iso|img|vhdx?|"
                      r"apk|chm|cpl|dll|url)$", re.IGNORECASE)
_BASIC = ("From", "Sender", "To", "Cc", "Reply-To", "Return-Path", "Subject", "Date", "Message-ID",
          "X-Mailer", "User-Agent", "X-Originating-IP")
_AUTH = ("authentication-results", "arc-authentication-results", "received-spf")


class _TooMuch(ValueError):
    pass


def parse_message(data: bytes) -> EmailMessage:
    """``BytesParser`` that gives up on bombs. Raises ModuleError(bad_input)."""
    lines = data.count(b"\n") + data.count(b"\r")
    levels = min(MAX_PARTS, data.lower().count(b"boundary"))
    if lines * (levels + 1) > MAX_LINE_CHECKS:
        raise ModuleError("the message has too many lines and parts to read safely", code="bad_input")
    count = {"parts": 0, "headers": 0}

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
            super().set_raw(name, value[:MAX_HEADER])   # type: ignore[misc]

    try:
        return BytesParser(Limited, policy=policy.default.clone(message_factory=Limited)).parsebytes(data)
    except _TooMuch as e:
        raise ModuleError(f"the message was not read: {e}", code="bad_input") from e
    except (RecursionError, ValueError, LookupError, AttributeError, TypeError) as e:
        raise ModuleError(f"the message cannot be parsed ({type(e).__name__})", code="bad_input") from e


def _clean(raw: str) -> str:
    """Raw header text: unfolded, undecodable bytes replaced."""
    return " ".join(raw.encode("utf-8", "surrogateescape").decode("utf-8", "replace").split())


def _decoded(name: str, raw: str) -> str:
    """Header with RFC 2047 words decoded, or as it stands when the library cannot read it."""
    text = _clean(raw)
    try:
        text = str(policy.default.header_factory(name, text))
    except (RecursionError, ValueError, LookupError, AttributeError, TypeError):
        pass
    return _HIDDEN.sub("", text)


def _addresses(text: str) -> list[str]:
    """Addresses of a header; the ones in <> when there are any (a display name can hold a decoy)."""
    angled = re.findall(r"<([^<>\s]{3,320})>", text)
    found = [a for a in angled if _ADDR.fullmatch(a)] or _ADDR.findall(text)
    return dedupe(a.lower() for a in found)[:50]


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


def read_headers(msg: EmailMessage, trusted_hosts: list[str]) -> dict[str, Any]:
    raw = [(str(k), str(v)) for k, v in msg.raw_items()]
    where = [i for i, (k, _) in enumerate(raw) if k.lower() == "received"][:MAX_HOPS]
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
        if low in _AUTH and len(auth) < 20:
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
        elif low == "dkim-signature" and len(dkim) < 10:
            tags = dict(p.strip().split("=", 1) for p in _clean(value).split(";") if "=" in p)
            dkim.append({"domain": clip(tags.get("d", "").strip(), 255),
                         "selector": clip(tags.get("s", "").strip(), 255), "forgeable": i > line})
    basic: dict[str, str] = {}
    for name, value in raw:
        key = next((b for b in _BASIC if b.lower() == name.lower()), None)
        if key and key not in basic:
            basic[key] = clip(_decoded(key, value), 1000)
    names = [k.lower() for k, _ in raw]
    repeated = [b for b in ("From", "Subject", "Date", "To") if names.count(b.lower()) > 1]
    return {"headers": basic, "hops": hops, "auth": auth, "dkim": dkim, "repeated": repeated}


def suspicious(headers: dict[str, str]) -> list[str]:
    out: list[str] = []
    sender = _addresses(headers.get("From", ""))
    if not sender:
        return ["no readable From address"]
    if len(sender) > 1:
        out.append("more than one From address")
    first = sender[0]
    shown = headers["From"].partition("<")[0] if "<" in headers["From"] else ""
    decoy = [a.lower() for a in _ADDR.findall(shown) if a.lower() != first]
    if decoy:
        out.append(f"the From name shows {decoy[0]} but the address is {first}")
    reply = _addresses(headers.get("Reply-To", ""))
    if reply and first not in reply:
        out.append(f"Reply-To {reply[0]} is not the From address {first}")
    back = _addresses(headers.get("Return-Path", ""))
    a, b = first.rpartition("@")[2], back[0].rpartition("@")[2] if back else ""
    if b and a != b and not is_subdomain(a, b) and not is_subdomain(b, a):
        out.append(f"Return-Path domain {b} is not the From domain {a} (normal for newsletters)")
    return out


def html_text(source: str) -> str:
    """Visible text and link targets of an HTML part. Nothing is rendered or loaded."""
    source = source[:MAX_BODY]
    links = dedupe(html.unescape(m[1]) for m in _HREF.finditer(source))[:200]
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


def _payload(part: EmailMessage) -> bytes:
    try:
        data = part.get_payload(decode=True)
    except (ValueError, LookupError, AttributeError, TypeError, RecursionError):
        return b""
    return data if isinstance(data, bytes) else b""


def read_parts(msg: EmailMessage) -> tuple[str, list[dict[str, Any]]]:
    """(text of the body, list of attachments)."""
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
        except (RecursionError, ValueError, LookupError, AttributeError, TypeError):
            ctype, disposition, name, charset = "unreadable header", None, None, "utf-8"
        attached = ctype == "message/rfc822"
        if part.is_multipart() and not attached:
            stack.extend((p, depth + 1) for p in reversed(part.get_payload()))
            continue
        if ctype in ("text/plain", "text/html") and not name and disposition != "attachment":
            data = _payload(part)[:MAX_BODY]
            try:
                text = data.decode(charset, "replace")
            except (LookupError, ValueError):
                text = data.decode("utf-8", "replace")
            (plain if ctype == "text/plain" else rich).append(text)
            continue
        raw = str(name or "")
        shown = clip(_HIDDEN.sub("", raw), 255)
        entry: dict[str, Any] = {"name": shown or None, "type": clip(ctype, 100)}
        if attached:
            entry["note"] = "attached message; save it on its own to read it"
        else:
            data = _payload(part)
            entry |= {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        flags = [text for text, hit in (
            ("hidden characters in the name", _HIDDEN.search(raw)),
            ("double extension", _DOUBLE_EXT.search(shown)),
            ("can run code when opened", _PROGRAM.search(shown))) if hit]
        if flags:
            entry["flags"] = flags
        files.append({k: v for k, v in entry.items() if v is not None})
    body = "\n".join(plain) + "\n" + "\n".join(html_text(h) for h in rich)
    return body[:MAX_BODY], files


def analyse(data: bytes, trusted_hosts: list[str]) -> dict[str, Any]:
    msg = parse_message(data)
    out = read_headers(msg, trusted_hosts)
    out["suspicious"] = suspicious(out["headers"])
    if out["repeated"]:
        out["suspicious"].append(f"repeated header: {', '.join(out['repeated'])}")
    out["body"], out["attachments"] = read_parts(msg)
    return out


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
        "이름과 해시를 보여 줍니다. 발신자가 위조할 수 있는 헤더를 표시하며 첨부 파일은 열지 않습니다."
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
        r = await asyncio.to_thread(analyse, data, hosts)
        if not r["headers"] and not r["hops"]:
            raise ModuleError("no e-mail headers in this file", code="bad_input")
        end = re.search(rb"\r?\n\r?\n|\r\r", data)
        ev = await ctx.save_evidence(data[:end.start() if end else len(data)][:1_000_000],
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
            "dkim_signatures": r["dkim"], "suspicious": r["suspicious"],
            "attachments": r["attachments"][:MAX_ATTACHMENTS], "attachment_count": len(r["attachments"]),
            "text": clip(" ".join(r["body"].split()), EXCERPT),
            "note": "SPF, DKIM and DMARC are as recorded by the receiving server, not checked again. "
                    "'forgeable' lines, and all of From, To, Subject and Date, are the sender's claim.",
        })
        if upd:
            yield upd
        for f in self._addresses(entity, r, ev.sha256):
            yield f
        for a in r["attachments"][:MAX_ATTACHMENTS]:
            h = mk("hash", a.get("sha256"), n, evidence=ev.sha256, algorithm="sha256",
                   attachment=a.get("name"), size=a.get("size"), flags=a.get("flags"))
            if h:
                yield h
                yield rel(h, entity, "derived_from", n, algorithm="sha256")
        for f in findings(entity, r["body"], n, ev.sha256):
            yield f

    def _addresses(self, entity: Entity, r: dict[str, Any], evidence: str) -> list[Any]:
        out: list[Any] = []
        seen: set[str] = set()

        def add(type_: str, value: str, **attrs: Any) -> None:
            e = mk(type_, value, self.name, evidence=evidence, **attrs)
            if e is not None and e.id not in seen:
                seen.add(e.id)
                out.extend((e, rel(entity, e, "mentions", self.name, **attrs)))

        for key in ("From", "Sender", "Reply-To", "Return-Path", "To", "Cc"):
            for address in _addresses(r["headers"].get(key, "")):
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
