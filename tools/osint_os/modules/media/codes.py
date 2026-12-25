"""media.codes — QR, Data Matrix, Aztec, PDF417 and bar codes in a local picture (offline, sandboxed).

``ffmpeg`` turns the picture into grey pixels (fixed demuxer and decoder), ``osint-codes`` (zxing-cpp, see
``_codes_tool.py``) reads the codes; both run in the sandbox without network. Nothing in a code is opened.

The payload is **untrusted**: control, bidi and other invisible characters are shown as ``\\u202e``; 4 KB per
code, 50 codes per picture. Secrets never reach the case (``_secrets.py``): a two-factor key, a private key, a
password, a login link and the like are named by kind only, and of a Wi-Fi code the name of the network is
kept, never the password. The output of the tool is not stored as evidence and not repeated in an error for
that reason; the evidence is our own cleaned list.
"""

from __future__ import annotations

import asyncio
import json
import re
import unicodedata
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import quote, unquote

from ...core.detect import detect, mask_sensitive
from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from . import _textscan as ts
from ._common import as_dict, clip, dedupe, mk, opt_int, rel
from ._files import input_path, read_all
from ._notes import SECRETS, say
from ._picture import MAX_BYTES, TooBig, container, grey, picture_kind
from ._secrets import forms, secret_kind

MAX_CODES = 50
MAX_TEXT = 4096
#: A phone photo keeps its size; larger ones are reduced. zxing itself also looks at reduced copies.
SCALE = "scale=w='min(iw,4096)':h='min(ih,4096)':force_original_aspect_ratio=decrease:flags=area"
FORMATS = {"QRCode": "QR", "MicroQRCode": "Micro QR", "RMQRCode": "rMQR", "DataMatrix": "Data Matrix",
           "Aztec": "Aztec", "PDF417": "PDF417", "MicroPDF417": "MicroPDF417", "MaxiCode": "MaxiCode",
           "EAN13": "EAN-13", "EAN8": "EAN-8", "UPCA": "UPC-A", "UPCE": "UPC-E", "Code128": "Code 128",
           "Code39": "Code 39", "Code93": "Code 93", "ITF": "ITF", "Codabar": "Codabar"}
_PRODUCT = frozenset({"EAN-13", "EAN-8", "UPC-A", "UPC-E"})
TYPES = frozenset({"url", "email", "phone", "crypto_address", "geo"})

_WIFI = re.compile(r"\bwifi:\s*(?=[a-z][a-z0-9]{0,2}:)", re.IGNORECASE)
_SECURITY = re.compile(r"(?:wpa[23]?(?:[ /-](?:wpa[23]|psk|eap|personal|enterprise))?|wep|sae|nopass|eap)",
                       re.IGNORECASE)


def visible(s: str) -> str:
    """Characters nobody would see, or that turn the text around, as ``\\u202e``; line ends and tabs stay."""
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(c if c in "\n\t" or unicodedata.category(c) not in
                   ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp") else
                   f"\\u{ord(c):04x}" if ord(c) < 0x10000 else f"\\U{ord(c):08x}" for c in s)


def _escaped_url(s: str) -> str:
    """The same address with invisible characters percent-encoded, as a browser would send it."""
    return "".join(c if c in "\n\t" or visible(c) == c else quote(c, errors="replace")
                   for c in s.replace("\r", "\n"))


def _fields(s: str) -> dict[str, list[str]]:
    """``KEY:value;`` pairs of WIFI:, MECARD: and MATMSG: codes; ``\\;`` is a semicolon in a value."""
    out: dict[str, list[str]] = {}
    for part in re.findall(r"(?:[^;\\]|\\.)+", s, re.DOTALL)[:100]:
        key, sep, value = part.partition(":")
        if sep and value:
            out.setdefault(key.strip().upper(), []).append(re.sub(r"\\(.)", r"\1", value))
    return out


def _vcard(s: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in re.sub(r"\r?\n[ \t]", "", s).splitlines()[:300]:
        key, sep, value = line.partition(":")
        name = key.partition(";")[0].rpartition(".")[2].strip().upper()
        if sep and name in ("TEL", "EMAIL", "URL"):
            out.setdefault(name, []).append(re.sub(r"\\(.)", r"\1", value.strip()))
    return out


def _phone(v: str) -> str:
    """With the country code when the way it is written tells the country (010-1234-5678)."""
    return next((p for t, p in ts.candidates(v) if t == "phone"), v)


def _contact(f: dict[str, list[str]]) -> list[tuple[str, str]]:
    return [(type_, re.sub(r"(?i)^(?:tel|mailto):", "", v).partition("?" if type_ == "email" else ";")[0])
            for key, type_ in (("TEL", "phone"), ("EMAIL", "email"), ("TO", "email"), ("URL", "url"))
            for v in f.get(key, [])[:20]]


def _wifi(s: str) -> dict[str, Any] | None:
    """Name and kind of protection of a network when there is a Wi-Fi code anywhere in the text."""
    for text in forms(s)[0]:
        if m := _WIFI.search(text):
            f = _fields(text[m.end():])
            name, kind = f.get("S", []), f.get("T", [""])[0].strip()
            keep = {}
            # two names: a password with a semicolon in it can look like the second
            if len(name) == 1 and not secret_kind(name[0]):
                keep["network"] = visible(mask_sensitive(clip(name[0], 64)))
            return {**keep, "security": kind} if _SECURITY.fullmatch(kind) else keep
    return None


def read_payload(s: str, fmt: str) -> tuple[str, dict[str, Any], list[tuple[str, str]]]:
    """(kind, attributes to keep, items) of the text of one code. A secret keeps nothing but its kind."""
    if (keep := _wifi(s)) is not None:
        return "wifi", keep, []
    if kind := secret_kind(s):
        return kind, {"withheld": True}, []
    head = s.strip().partition(":")[0].strip().lower()
    if fmt in _PRODUCT:
        return "product", {"text": visible(s)}, []
    s = mask_sensitive(s)
    rest = s.strip().partition(":")[2]
    keep = {"text": visible(s)}
    if head == "begin" and rest[:5].upper() == "VCARD":
        return "contact", keep, _contact(_vcard(s))
    if head in ("mecard", "matmsg", "bizcard"):
        return "contact" if head != "matmsg" else "email", keep, _contact(_fields(rest))
    if head == "mailto":
        return "email", keep, [("email", unquote(a)) for a in rest.partition("?")[0].split(",")[:20]]
    if head in ("tel", "sms", "smsto", "mms", "mmsto"):
        return "phone" if head == "tel" else "message", keep, [("phone", re.split(r"[:;?]", rest)[0])]
    if head == "geo":
        return "geo", keep, [("geo", ",".join(re.split(r"[;?]", rest)[0].split(",")[:2]))]
    plain = re.sub(r"(?i)^url(?:to)?:", "", _escaped_url(s.strip()))
    if re.fullmatch(r"(?i)www\.[^\s.]+\.\S+", plain):
        plain = "https://" + plain
    if re.fullmatch(r"(?i)https?://\S+", plain):
        return "url", keep, [("url", plain)]
    # bitcoin:ADDRESS?amount=…, ethereum:0x…@1
    wallet = re.split(r"[?@/]", rest)[0] if re.fullmatch(r"[a-z]{3,20}", head) else ""
    for v in dedupe([wallet, s.strip()]):
        found = detect(v)[:1] if v and len(v) <= 200 else []
        if found and found[0]["type"] in ("crypto_address", "url"):
            return found[0]["type"].partition("_")[0], keep, [(found[0]["type"], found[0]["value"])]
    return "text", keep, [c for c in ts.candidates(_escaped_url(s)) if c[0] in TYPES]


def parse_tool(stdout: bytes) -> tuple[list[dict[str, Any]], bool]:
    """The answer of ``osint-codes``, checked: it has read hostile data."""
    try:
        got = json.loads(stdout[:4_000_000])
    except (ValueError, RecursionError) as e:
        raise ModuleError("osint-codes gave no usable answer") from e
    codes = as_dict(got).get("codes")
    if not isinstance(codes, list):
        raise ModuleError("osint-codes gave no usable answer")
    out = [c for c in codes[:MAX_CODES] if isinstance(c, dict) and isinstance(c.get("text"), str)]
    return out, got.get("more") is True or len(codes) > MAX_CODES


class Codes(Module):
    name = "media.codes"
    title = "Codes in a picture (QR, bar codes)"
    title_ko = "사진 속 코드 (QR, 바코드)"
    description = ("Reads QR, Data Matrix, Aztec, PDF417 and bar codes in a local picture. Nothing in them "
                   "is opened; passwords and keys are not kept.")
    description_ko = ("사진 속 QR, Data Matrix, Aztec, PDF417, 바코드를 읽습니다. 안에 든 주소는 열지 않고, "
                      "비밀번호와 키는 저장하지 않습니다.")
    category = "media"
    input_types = frozenset({"file", "image"})
    output_types = TYPES
    level = "passive"
    hosts = ()
    requires_bins = ("ffmpeg", "osint-codes")
    timeout = 300.0             # large pictures are decoded one after the other
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        max_bytes = opt_int(ctx, n, "max_bytes", MAX_BYTES, 1, 1024**3)
        path, size = input_path(entity, 1 << 50)
        with open(path, "rb") as fh:
            head = fh.read(400)
        kind = picture_kind(head)
        if kind is None and container(head):    # a video: its frames are pictures of their own
            return
        if kind is None or kind == "heic":      # a document is no reason for an error
            yield say("picture_heic" if kind else "picture_unsupported")
            return
        if size > max_bytes:
            raise ModuleError(f"file too large ({size} bytes > {max_bytes})", code="bad_input")
        data = await asyncio.to_thread(read_all, path, max_bytes)
        try:
            pgm = await grey(ctx, data, kind, SCALE, "pgm")
        except TooBig as e:
            yield e.note
            return
        res = await ctx.run_bin(["osint-codes", "input.pgm"], timeout=60.0, network=False,
                                workdir_files={"input.pgm": pgm})
        if res.timed_out:
            raise ModuleError("osint-codes timed out without a result", code="timeout")
        if res.returncode != 0:         # what it printed can hold a piece of a code: not repeated here
            raise ModuleError(f"osint-codes failed (exit {res.returncode})")
        raw, more = parse_tool(res.stdout)
        if not raw:
            yield say("no_codes")
            if entity.attrs.get("codes") and (upd := mk(entity.type, entity.value, n)):  # of an import
                upd.attrs.update(codes=[], code_count=0)
                yield upd
            return
        codes: list[dict[str, Any]] = []
        items: list[tuple[str, str, str]] = []
        for c in raw:
            fmt = FORMATS.get(str(c.get("format")), clip(c.get("format"), 20))
            text = c["text"].encode("utf-8", "replace")[:MAX_TEXT].decode("utf-8", "ignore")
            if c.get("binary") is True or not text:
                length = c.get("size")
                codes.append({"format": fmt, "kind": "binary",
                              "bytes": length if isinstance(length, int) else None})
                continue
            what, keep, found = read_payload(text, fmt)
            entry = {"format": fmt, "kind": what, **keep}
            if keep.get("withheld"):
                yield say("code_secret", warning=True, kind=SECRETS[what][0])
            elif what == "wifi":
                yield say("code_wifi", network=keep.get("network", "?"))
            else:
                if c.get("cut") is True:
                    entry["cut"] = True
                    yield say("code_cut")
                if visible(text) != text.replace("\r\n", "\n").replace("\r", "\n"):
                    entry["hidden_characters"] = True
                    yield say("code_hidden", warning=True)
            codes.append(entry)
            items += [(t, v, fmt) for t, v in found]
        ev = await ctx.save_evidence(
            json.dumps(codes, ensure_ascii=False, indent=1).encode("utf-8", "replace"),
            content_type="application/json", note=f"{n}: codes read (secrets left out)",
            entity_ids=[entity.id])
        yield ev
        if more:
            yield say("codes_more", warning=True)
        upd = mk(entity.type, entity.value, n, codes=codes, code_count=len(codes), codes_evidence=ev.sha256)
        if upd:
            yield upd
        for type_, value, fmt in dict.fromkeys(items):
            e = mk(type_, _phone(value) if type_ == "phone" else value, n, evidence=ev.sha256)
            if e is not None and e.id != entity.id:
                yield e
                yield rel(entity, e, "mentions", n, found_in=entity.value, via="code", format=fmt)
