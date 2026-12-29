"""The prepared questions: those of ``guidance.PROMPTS`` and three more. Claude Code shows them as
``/mcp__osint__<name>``. Studio has the same five in the language of the investigator
(gui/src/lib/questions.js). Plain text, no imports of the engine (osint-mcp runs as ``osint-ai``).
"""
from __future__ import annotations

import re

from .guidance import PROMPTS

#: Characters that nobody sees: those of ``untrusted._RANGES`` (a test compares them), which needs the engine.
_UNSEEN = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\xad\u061c\u180e\u200b-\u200f\u2028-\u202e"
                     "\u2060-\u206f\ufeff\ufff9-\ufffb\U000e0000-\U000e007f\U000e0100-\U000e01ef]")

_END = (
        " Work in the open case (ask me which case if you do not know). End with a summary, also in the "
        "case (write_summary): what speaks for it and what against it, each with its source and how sure "
        "it is, what you could not check, and what I can check myself.")

# name -> (title, description, [(argument, description, required)], text), like guidance.PROMPTS
QUESTIONS: dict[str, tuple[str, str, list[tuple[str, str, bool]], str]] = {
    **PROMPTS,
    "check_site": (
        "Is this shop or site real?", "Who runs a site or company, and what speaks for and against it",
        [("site", "The address of the site or the name of the company", True)],
        "Is this shop, site or company real: {site}? Check who runs it by its own words, how old the "
        "domain is, whether address, business number and contact fit together, which other sites share "
        "something with it, and what others write about it. Look at the company, not at the private life "
        "of the people behind it. Do not order, sign up or write to anybody." + _END),
    "check_picture": (
        "Where and when was this picture taken?", "Place and time of a picture, and where else it is",
        [("picture", "The picture: its id in the case or its address", True)],
        "Where and when was this picture taken, and where else is it: {picture}? Keep apart what the file "
        "says, what can be seen in it and what pages write about it. Look for the oldest page that has it "
        "and say whether the picture fits what is claimed there. Do not say who somebody is by the face. "
        "If it shows a private person or a home, leave the place out and say that you did." + _END),
    "check_claim": (
        "Is this claim or article true?", "Follows a claim or an article to its first source",
        [("claim", "The claim, or the address of the article", True)],
        "Is this claim or article true: {claim}? Say first what exactly is claimed. Find the first source, "
        "look for sources that do not copy from each other, and check date, figures, quotes and pictures. "
        "Name what contradicts it. Leave out private data of private persons. End with one of: true, "
        "false, misleading, not decided." + _END),
}


def question_text(name: str, args: dict[str, str]) -> str:
    """Raises KeyError for an unknown question, ValueError for a missing argument."""
    _title, _about, wanted, text = QUESTIONS[name]
    given = {k: " ".join(_UNSEEN.sub("", " ".join(str(args.get(k) or "").split())).split())[:300]
             for k, _d, _r in wanted}
    if missing := [k for k, _d, required in wanted if required and not given[k]]:
        raise ValueError(f"missing argument: {', '.join(missing)}")
    return text.format(**{k: v or "nothing" for k, v in given.items()})
