"""media.document_text — text of a local PDF or plain-text file (offline).

PDF: ``pdftotext`` (poppler) in the bubblewrap sandbox without network; the file is copied in
under a constant name. Only pdftotext is used: it does not go through poppler's Splash renderer
or pdfdetach, where the unfixed advisories are (docs/security/deps.lock.md). Text files are
decoded in-process. The full text is stored as evidence; the entity gets an excerpt,
``Label: value`` fields and dates, and e-mails / URLs / phones / @handles become entities.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

from ...core.detect import mask_sensitive
from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import clip, info, mk, opt_int, warn
from ._files import input_path, read_all, safe_suffix
from ._textscan import TYPES, findings, left_out, look

DEFAULT_MAX = 256 * 1024**2
MAX_TEXT_FILE = 10 * 1024**2
MAX_WEB_TEXT = 4_000_000        # characters: a page of the web can name a small PDF that unpacks to very much
EXCERPT = 2000
TEXT_SUFFIXES = frozenset({".txt", ".md", ".csv", ".tsv", ".log", ".json", ".xml",
                           ".srt", ".vtt", ".ics"})   # .eml: media.email_file


def decode_text(data: bytes) -> str | None:
    """Text of a plain-text file, or None when it is binary."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    if b"\0" in data[:8192]:
        return None
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("latin-1")


class DocumentText(Module):
    name = "media.document_text"
    title = "Document text (PDF, text files)"
    title_ko = "문서 텍스트 (PDF, 텍스트 파일)"
    description = "Reads a local PDF or text file: labelled fields, dates, e-mails, links, handles."
    description_ko = "PDF나 텍스트 파일에서 항목, 날짜, 이메일, 링크, 계정 이름 같은 단서를 찾아요."
    category = "media"
    input_types = frozenset({"file"})
    output_types = TYPES
    level = "passive"
    hosts = ()
    requires_bins = ("pdftotext",)
    timeout = 120.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        max_bytes = opt_int(ctx, n, "max_bytes", DEFAULT_MAX, 1, 1024**3)
        path, size = input_path(entity, max_bytes)
        suffix = safe_suffix(path)
        with open(path, "rb") as fh:
            head = fh.read(1024)
        pages = None
        if b"%PDF-" in head:
            data = await asyncio.to_thread(read_all, path, max_bytes)
            res = await ctx.run_bin(["pdftotext", "-layout", "-enc", "UTF-8", "input.pdf", "-"],
                                    timeout=90.0, network=False, workdir_files={"input.pdf": data})
            if res.timed_out:
                raise ModuleError("pdftotext timed out", code="timeout")
            text = res.stdout.decode("utf-8", "replace")
            if res.returncode != 0 and not text.strip():
                raise ModuleError(f"pdftotext failed (exit {res.returncode}): "
                                  f"{clip(res.stderr.decode('utf-8', 'replace'), 200)}")
            pages = text.count("\f") or None
        elif suffix in TEXT_SUFFIXES:
            if size > MAX_TEXT_FILE:
                raise ModuleError(f"text file too large ({size} bytes > {MAX_TEXT_FILE})", code="bad_input")
            decoded = decode_text(await asyncio.to_thread(read_all, path, MAX_TEXT_FILE))
            if decoded is None:
                yield warn("the file has a text extension but binary content; not read")
                return
            text = decoded
        else:
            yield info("not a PDF or a known text format; nothing to read")
            return
        if not text.strip():
            yield warn("no text in this document; if it is a scan, export the pages as images "
                       "and run media.ocr on them")
            return
        if entity.attrs.get("url") and len(text) > MAX_WEB_TEXT:
            text = text[:MAX_WEB_TEXT]
            yield warn(f"a very long text from a web file: only the first {MAX_WEB_TEXT} characters are kept",
                       "partial")
        ev = await ctx.save_evidence(text.encode("utf-8"), content_type="text/plain",
                                     note=f"{n}: extracted text", entity_ids=[entity.id])
        yield ev
        # identity and card numbers stay in the evidence file only
        text = await asyncio.to_thread(mask_sensitive, text)
        clues = await look(text)
        for note in left_out(clues.left, clues.unread):
            yield note
        flat = " ".join(text.split())
        upd = mk(entity.type, entity.value, n, text_evidence=ev.sha256, pages=pages, words=len(flat.split()),
                 fields=clues.fields or None, dates=clues.dates, text=clip(flat, EXCERPT))
        if upd:
            yield upd
        for f in findings(entity, clues, n, ev.sha256):
            yield f
