"""Languages of the text recognition (contract M5): which are installed, and the choice of a case."""
from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

KEY = "ocr_langs"               # case setting; modules read it as ctx.settings["case"]["ocr_langs"]
DEFAULT = ("eng", "kor")
MAX = 3                         # every further one makes the recognition slower and worse
TESSDATA = ("/usr/share/tesseract-ocr/*/tessdata", "/usr/share/tessdata")
_ID = re.compile(r"[a-z]{3}(?:_[a-z]{3,4})?")
_NOT_A_LANGUAGE = re.compile(r"osd|equ|snum|.*_vert")
NAMES: dict[str, tuple[str, str]] = {
    "eng": ("English", "영어"), "kor": ("Korean", "한국어"), "jpn": ("Japanese", "일본어"),
    "chi_sim": ("Chinese (simplified)", "중국어(간체)"), "chi_tra": ("Chinese (traditional)", "중국어(번체)"),
    "rus": ("Russian", "러시아어"), "ukr": ("Ukrainian", "우크라이나어"), "ara": ("Arabic", "아랍어"),
}
_MORE = {"cym": ("Welsh", "웨일스어")}          # shown only where it is installed


def installed() -> set[str]:
    found = {f.name.removesuffix(".traineddata") for pattern in TESSDATA
             for f in Path("/").glob(f"{pattern.lstrip('/')}/*.traineddata")}
    return {x for x in found if _ID.fullmatch(x) and not _NOT_A_LANGUAGE.fullmatch(x)}


def languages() -> list[dict[str, Any]]:
    have = installed()
    names = NAMES | {x: _MORE.get(x, (x, x)) for x in sorted(have - set(NAMES))}
    return [{"id": x, "name": en, "name_ko": ko, "installed": x in have} for x, (en, ko) in names.items()]


def well_formed(langs: Any) -> list[str]:
    """1 to ``MAX`` different language ids in their order, or ValueError."""
    if isinstance(langs, str) or not isinstance(langs, Iterable):
        raise ValueError("ocr_langs must be a list")
    out = list(dict.fromkeys(langs))
    if not 1 <= len(out) <= MAX or not all(isinstance(x, str) and _ID.fullmatch(x) for x in out):
        raise ValueError(f"choose 1 to {MAX} languages for the text recognition")
    return out


def clean(langs: Any) -> list[str]:
    out = well_formed(langs)
    if missing := [x for x in out if x not in installed()]:
        raise ValueError(f"no text recognition for this language is installed: {', '.join(missing)}")
    return out
