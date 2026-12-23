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

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import clip, info, mk, opt_int, warn
from ._files import input_path, read_all, safe_suffix
from ._textscan import dates, fields, findings

DEFAULT_MAX = 256 * 1024**2
MAX_TEXT_FILE = 10 * 1024**2
EXCERPT = 2000
TEXT_SUFFIXES = frozenset({".txt", ".md", ".csv", ".tsv", ".log", ".json", ".xml",
                           ".srt", ".vtt", ".eml", ".ics"})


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
    description = "Reads a local PDF or text file: labelled fields, dates, e-mails, links, handles."
    category = "media"
    input_types = frozenset({"file"})
    output_types = frozenset({"email", "url", "phone", "username"})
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
                raise ModuleError("pdftotext timed out")
            text = res.stdout.decode("utf-8", "replace")
            if res.returncode != 0 and not text.strip():
                raise ModuleError(f"pdftotext failed (exit {res.returncode}): "
                                  f"{clip(res.stderr.decode('utf-8', 'replace'), 200)}")
            pages = text.count("\f") or None
        elif suffix in TEXT_SUFFIXES:
            if size > MAX_TEXT_FILE:
                raise ModuleError(f"text file too large ({size} bytes > {MAX_TEXT_FILE})")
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
        ev = await ctx.save_evidence(text.encode("utf-8"), content_type="text/plain",
                                     note=f"{n}: extracted text", entity_ids=[entity.id])
        yield ev
        flat = " ".join(text.split())
        upd = mk(entity.type, entity.value, n, text_evidence=ev.sha256, pages=pages, words=len(flat.split()),
                 fields=fields(text) or None, dates=dates(text), text=clip(flat, EXCERPT))
        if upd:
            yield upd
        for f in findings(entity, text, n, ev.sha256):
            yield f
