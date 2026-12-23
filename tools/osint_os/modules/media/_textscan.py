"""Clues in extracted text (documents, OCR): entities, ``Label: value`` lines and dates.

Pure functions over **untrusted** text: input is capped, every regex is linear (bounded
repeats, no nested quantifiers) and every hit still goes through the ``Entity`` constructor.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from ...core.entities import Entity, Relation
from ._common import clip, dedupe, mk, rel

MAX_SCAN = 1_000_000
MAX_PER_TYPE = 50
MAX_FIELDS = 40
MAX_DATES = 50

_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,6}")
_URL = re.compile(r"\bhttps?://[^\s<>\"'\\^`{|}]{3,2000}", re.IGNORECASE)
_PHONE = re.compile(r"(?<![\w+])\+\d[\d ()-]{6,20}\d(?!\w)")
_HANDLE = re.compile(r"(?<![\w@./])@([A-Za-z0-9_](?:[A-Za-z0-9_.]{1,28})[A-Za-z0-9_])(?![\w@])")
_FIELD = re.compile(r"^[ \t]{0,40}([^\W\d_][^:\n]{1,39}):[ \t]{1,40}(\S[^\n]{0,299})$", re.MULTILINE)
_MONTHS = (r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?|"
           r"Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)")
_DATE = re.compile(
    r"(?<![\d/.-])(?:\d{1,2}[/.-]\d{1,2}[/.-]\d{4}|\d{4}-\d{2}-\d{2}"
    rf"|\d{{1,2}}(?:st|nd|rd|th)? {_MONTHS} \d{{4}}|{_MONTHS} \d{{1,2}},? \d{{4}})(?![\d/-])",
    re.IGNORECASE)


def fields(text: str) -> dict[str, str]:
    """``Label: value`` lines (case files, forms, letters). First value of a label wins."""
    out: dict[str, str] = {}
    for m in _FIELD.finditer(text[:MAX_SCAN]):
        label = " ".join(m.group(1).split())
        if len(label.split()) > 5 or "//" in label:     # a sentence, not a label
            continue
        out.setdefault(clip(label, 40), clip(m.group(2).strip(), 300))
        if len(out) >= MAX_FIELDS:
            break
    return out


def dates(text: str) -> list[str]:
    return dedupe(m.group(0) for m in _DATE.finditer(text[:MAX_SCAN]))[:MAX_DATES]


def candidates(text: str) -> Iterator[tuple[str, str]]:
    text = text[:MAX_SCAN]
    emails = dedupe(m.group(0).rstrip(".-") for m in _EMAIL.finditer(text))[:MAX_PER_TYPE]
    yield from (("email", e) for e in emails)
    urls = dedupe(m.group(0).rstrip(".,;:!?)]") for m in _URL.finditer(text))[:MAX_PER_TYPE]
    yield from (("url", u) for u in urls)
    yield from (("phone", p) for p in dedupe(m.group(0) for m in _PHONE.finditer(text))[:MAX_PER_TYPE])
    yield from (("username", h) for h in dedupe(m.group(1) for m in _HANDLE.finditer(text))[:MAX_PER_TYPE])


def findings(source: Entity, text: str, module: str, evidence: str) -> Iterator[Entity | Relation]:
    """Entities found in ``text``, each linked to ``source`` with a ``mentions`` relation."""
    for type_, value in candidates(text):
        e = mk(type_, value, module, evidence=evidence, found_in=source.value)
        if e is not None and e.id != source.id:
            yield e
            yield rel(source, e, "mentions", module)
