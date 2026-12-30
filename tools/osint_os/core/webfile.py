"""A picture or document at a public address (gateway tool ``open_page``): what it is, going by its content
and never by what the server or the address calls it, and the name of the item it becomes. Only first bytes
and fixed marks are looked at here; whatever parses the file runs in the sandbox (``modules/media``)."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

from .detect import mask_sensitive

MAX_FILE = 20_000_000           # and never more than ``max_body_bytes`` of the configuration
#: the end of an address that is no web page: nothing is gained by a browser there
FILE_ADDRESS = re.compile(r"(?i)\.(?:jpe?g|png|webp|gif|bmp|heic|heif|avif|tiff?|pdf|docx?|xlsx?|pptx?"
                          r"|od[tsp]|hwpx?|rtf)$")
_KNOWN = re.compile(r"(?i)\.(?:jpe?g|jfif|png|webp|gif|bmp|heic|heif|avif|tiff?|pdf)$")
_PICTURES = {"jpeg": ("image/jpeg", ".jpg"), "png": ("image/png", ".png"), "webp": ("image/webp", ".webp"),
             "gif": ("image/gif", ".gif"), "bmp": ("image/bmp", ".bmp"), "tiff": ("image/tiff", ".tif"),
             "heic": ("image/heic", ".heic"), "avif": ("image/avif", ".avif")}
_OOXML = "application/vnd.openxmlformats-officedocument."
#: in the list of contents at the end of the archive -> what it is
_ZIPPED = ((b"word/", "docx", _OOXML + "wordprocessingml.document"),
           (b"xl/", "xlsx", _OOXML + "spreadsheetml.sheet"),
           (b"ppt/", "pptx", _OOXML + "presentationml.presentation"))
_MIMETYPE = re.compile(rb"mimetype(application/(?:vnd\.oasis\.opendocument\.(text|spreadsheet|presentation)"
                       rb"|hwp\+zip))")
_OPEN = {b"text": "odt", b"spreadsheet": "ods", b"presentation": "odp", None: "hwpx"}
#: names of streams in the older container of Microsoft, which HWP uses, too
_OLE = (("HwpSummaryInformation", "hwp", "application/x-hwp"), ("WordDocument", "doc", "application/msword"),
        ("Workbook", "xls", "application/vnd.ms-excel"),
        ("PowerPoint Document", "ppt", "application/vnd.ms-powerpoint"))


@dataclass(frozen=True, slots=True)
class WebFile:
    kind: str                   # jpeg, png, ..., pdf, docx ...
    type: str                   # of the item: image | file
    mime: str
    ext: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def sniff(data: bytes) -> WebFile | None:
    """A picture, a PDF or an office document; None for all else (web pages, SVG, archives, programs)."""
    from ..modules.media._picture import picture_kind  # loads every module: at first use only
    if kind := picture_kind(data):
        kind = "avif" if kind == "heic" and data[8:12] in (b"avif", b"avis") else kind
        return WebFile(kind, "image", *_PICTURES[kind])
    kind, mime = _document(data)
    return WebFile(kind, "file", mime, f".{kind}") if kind else None


def _document(data: bytes) -> tuple[str, str]:
    if data[:1024].lstrip(b"\xef\xbb\xbf \t\r\n\0").startswith(b"%PDF-"):
        return "pdf", "application/pdf"
    if data.startswith(b"{\\rtf"):
        return "rtf", "application/rtf"
    if data.startswith(b"PK\x03\x04"):
        if m := _MIMETYPE.match(data, 30):
            return _OPEN[m[2]], m[1].decode("ascii")
        if data[30:130].startswith((b"[Content_Types].xml", b"_rels/", b"docProps/",
                                    b"word/", b"xl/", b"ppt/")):
            tail = data[-200_000:]
            return next(((k, mime) for mark, k, mime in _ZIPPED if mark in tail), ("", ""))
    if data.startswith(bytes.fromhex("d0cf11e0a1b11ae1")):
        return next(((k, mime) for name, k, mime in _OLE if name.encode("utf-16-le") in data), ("", ""))
    return "", ""


def name_for(url: str, ext: str) -> str:
    """The last part of the address as the name of a file, with the ending of what it really is: sites often
    send WebP at an address that ends in .jpg."""
    raw = unicodedata.normalize("NFC", unquote(urlsplit(url).path).replace("\\", "/")).rstrip("/")
    raw = mask_sensitive(raw.rpartition("/")[2])
    name = "".join(c if c.isalnum() or c in " ._-()+,=@#*" or unicodedata.category(c).startswith("M") else "_"
                   for c in raw)
    name = " ".join(name.split()).strip(".-_ ")
    if not name.lower().endswith(ext):
        name = _KNOWN.sub("", name) + ext
    stem = name[:-len(ext)][:100].strip(". ")
    return (stem or ("picture" if ext in {x for _, x in _PICTURES.values()} else "document")) + ext
